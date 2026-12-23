import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

import publication_orchestration
import publisher_workflow as workflow
from publication_result import PublicationResult
from publisher_candidate import GameShellOutputs
from publisher_metadata import SIGNING_SUBKEY


def redirect(url, status=302):
    headers = Message()
    headers["Location"] = url
    return HTTPError("https://api.github.com/", status, "redirect", headers, io.BytesIO())


def response(data, status=200):
    handle = io.BytesIO(data)
    handle.status = status
    return handle


def published(package="broot"):
    return PublicationResult(package=package, outcome="published", predecessor="a" * 40,
                             successor="b" * 40, observed_head="b" * 40, public_head="b" * 40,
                             public_converged=True)


class ArtifactDownloadTests(unittest.TestCase):
    def test_exact_id_download_preserves_original_zip_and_drops_auth(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.comment = b"preserve the complete ZIP stream"
            archive.writestr("evidence/package-names.txt", "example\n")
        url = "https://artifact-storage.example/path?opaque=signature"
        opener = Mock(side_effect=[redirect(url), response(data.getvalue())])
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "candidate.zip"
            workflow.download_archive(42, "test-token", archive, opener=opener)
            self.assertEqual(archive.read_bytes(), data.getvalue())

        api, storage = [call.args[0] for call in opener.call_args_list]
        self.assertEqual(api.full_url, "https://api.github.com/repos/T4T3Z0R/packages/actions/artifacts/42/zip")
        self.assertEqual(api.get_header("Authorization"), "Bearer test-token")
        self.assertEqual(storage.full_url, url)
        self.assertIsNone(storage.get_header("Authorization"))
        self.assertIsNone(storage.get_header("Cookie"))
        self.assertEqual(storage.get_header("Accept-encoding"), "identity")

    def test_insecure_redirect_and_second_hop_are_refused(self):
        for target in ("http://storage.example/path", "https://user@storage.example/path"):
            with self.subTest(target=target):
                opener = Mock(side_effect=redirect(target))
                with self.assertRaises(ValueError):
                    workflow.download_archive(42, "test-token", None, opener=opener)
                self.assertEqual(opener.call_count, 1)
        opener = Mock(side_effect=[redirect("https://storage.example/path"),
                                   redirect("https://another.example/path")])
        with self.assertRaisesRegex(ValueError, "artifact download failed"):
            workflow.download_archive(42, "test-token", None, opener=opener)
        self.assertEqual(opener.call_count, 2)

    def test_stream_byte_limit_including_response_without_length(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(workflow, "MAX_ARCHIVE_BYTES", 8):
            archive = Path(directory) / "candidate.zip"
            for size in (0, 8, 9):
                with self.subTest(size=size):
                    opener = Mock(side_effect=[redirect("https://storage.example/path"), response(b"a" * size)])
                    if size == 8:
                        workflow.download_archive(42, "test-token", archive, opener=opener)
                        self.assertEqual(archive.stat().st_size, 8)
                    else:
                        with self.assertRaises(ValueError):
                            workflow.download_archive(42, "test-token", archive, opener=opener)
                        self.assertLessEqual(archive.stat().st_size, 8)
                    archive.unlink()


class PublisherWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(subprocess.check_output(["mktemp", "-d", "/tmp/packages-actions.XXXXXXXX"],
                                                  text=True).strip())
        self.addCleanup(shutil.rmtree, self.scratch, ignore_errors=True)
        staging = tempfile.TemporaryDirectory()
        self.addCleanup(staging.cleanup)
        self.outputs = Path(staging.name) / "outputs"
        self.summary = Path(staging.name) / "summary"
        self.source = "c" * 40
        self.expected = "a" * 40
        self.inputs = {"publish": True, "expected_revision": self.expected, "source_ref": self.source}
        self.env = {
            "PUBLISH_PACKAGE": "gameshell", "SELECTED_SOURCE": self.source, "CANDIDATE_ARTIFACT_ID": "123",
            "WORKFLOW_INPUTS": json.dumps(self.inputs), "GAMESHELL_SOURCE_SHA": self.source,
            "GAMESHELL_PKGVER": "1.2.3", "GAMESHELL_PKGREL": "1",
            "GAMESHELL_PACKAGE_FILE": "gameshell-1.2.3-1-any.pkg.tar.zst", "GITHUB_OUTPUT": str(self.outputs),
            "GITHUB_STEP_SUMMARY": str(self.summary), "GITHUB_RUN_ID": "42",
        }

    def test_typed_handoff_and_verified_publication_exit(self):
        with patch.dict(os.environ, self.env, clear=True), patch.object(
                publication_orchestration, "publish", return_value=published("gameshell")) as publisher, \
                redirect_stdout(io.StringIO()) as log:
            self.assertEqual(workflow.main("publish", str(self.scratch)), 0)
        handoff = publisher.call_args.kwargs
        self.assertIs(handoff["inputs"]["publish"], True)
        self.assertEqual(handoff["inputs"], self.inputs)
        self.assertEqual(handoff["package"], "gameshell")
        self.assertEqual(handoff["root"], ROOT)
        self.assertEqual(handoff["archive"], self.scratch / "candidate.zip")
        self.assertEqual(handoff["selected_source"], self.source)
        self.assertEqual(handoff["artifact_id"], 123)
        self.assertIs(type(handoff["artifact_id"]), int)
        self.assertEqual(handoff["gameshell"], GameShellOutputs(self.source, "1.2.3", "1",
                         "gameshell-1.2.3-1-any.pkg.tar.zst"))
        self.assertEqual(self.outputs.read_text(), "result=" + (self.scratch / "result.json").read_text())
        self.assertEqual(log.getvalue(), "publication_" + self.outputs.read_text())

    def test_signing_secrets_are_removed_from_children_and_passed_to_callback_only(self):
        env = self.env | {"ARCH_REPO_SIGNING_KEY": "fixture-export", "ARCH_REPO_SIGNING_PASSPHRASE": "fixture-pass"}
        payload, signature = self.scratch / "example", self.scratch / "example.sig"

        def run(**kwargs):
            self.assertNotIn("ARCH_REPO_SIGNING_KEY", os.environ)
            self.assertNotIn("ARCH_REPO_SIGNING_PASSPHRASE", os.environ)
            kwargs["sign"](payload, signature)
            kwargs["sign"](payload, signature)
            return published("gameshell")

        def check_private_home(home, *args, **kwargs):
            self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o700)

        with patch.dict(os.environ, env, clear=True), patch.object(publication_orchestration, "publish", run), \
                patch.object(workflow, "gpg", side_effect=check_private_home) as gpg, \
                patch.object(workflow, "sign_detached") as sign, redirect_stdout(io.StringIO()) as log:
            self.assertEqual(workflow.publish(self.scratch), 0)
        self.assertNotIn("fixture-export", log.getvalue())
        self.assertNotIn("fixture-pass", log.getvalue())
        home = gpg.call_args_list[0].args[0]
        gpg.assert_any_call(home, "--import", input_data=b"fixture-export\n")
        gpg.assert_any_call(home, "--list-secret-keys", SIGNING_SUBKEY + "!")
        self.assertEqual(gpg.call_count, 2)
        self.assertEqual(home.parent, Path("/tmp"))
        self.assertFalse(home.exists())
        self.assertEqual(sign.call_count, 2)
        sign.assert_called_with(home, payload, signature, subkey=SIGNING_SUBKEY, passphrase=b"fixture-pass")
        self.assertEqual(stat.S_IMODE(self.scratch.stat().st_mode), 0o700)

    def test_verified_automatic_restoration_preserves_failure_and_sends_result(self):
        result = PublicationResult(package="gameshell", outcome="predecessor_restored", recovery="verified",
                                   predecessor=self.expected, restored="b" * 40, public_head="b" * 40,
                                   public_converged=True)
        env = self.env | {"PUBLISHER_STATUS": "failure"}
        with patch.dict(os.environ, env, clear=True), patch.object(
                publication_orchestration, "publish", return_value=result), patch.object(workflow, "notify") as send, \
                redirect_stdout(io.StringIO()) as log:
            self.assertEqual(workflow.main("publish", str(self.scratch)), 1)
            self.assertEqual(workflow.main("notify", str(self.scratch)), 0)
        self.assertIn("publication failed", send.call_args.args[0]["message"])
        self.assertIn("Recovery verified", send.call_args.args[0]["message"])
        status, _ = workflow.read_result(self.scratch, "failure")
        self.assertFalse(status["publication_verified"])
        self.assertTrue(status["restoration_verified"])
        self.assertEqual(json.loads(log.getvalue().removeprefix("publication_result=")),
                         result.summary() | {"notification": result.notification()})

    def test_notification_failure_leaves_verified_publication_and_summary(self):
        env = self.env | {"PUBLISHER_STATUS": "success", "NOTIFICATION_STATUS": "failure"}
        result = published("gameshell")
        result.selected_source = self.source
        result.artifact_id = 123
        result.artifact_digest = "sha256:" + "d" * 64
        result.approved_revision = self.expected
        result.run_id = 42
        result.run_attempt = 1
        result.release_id = 10
        result.packages = {"gameshell": "1.2.3-1"}
        result.confirmed_assets = {self.env["GAMESHELL_PACKAGE_FILE"]: 349}
        result.public_verified_assets = list(result.confirmed_assets)
        result.requests = {"rest_attempts": 1, "attempts": [
            {"operation": "admission", "status": 200, "request_id": "AB12:CD34",
             "rate_limit": {"remaining": 100}},
        ]}
        with patch.dict(os.environ, env, clear=True), patch.object(
                publication_orchestration, "publish", return_value=result) as publisher, \
                patch.object(workflow, "notify", side_effect=OSError("opaque response")), \
                redirect_stdout(io.StringIO()) as log:
            self.assertEqual(workflow.main("publish", str(self.scratch)), 0)
            self.assertEqual(workflow.main("notify", str(self.scratch)), 1)
            self.assertEqual(workflow.main("summarize", str(self.scratch)), 0)
            publisher.assert_called_once()
        self.assertIn("Publication verified — True", self.summary.read_text())
        self.assertIn("Pushover notification — failed", self.summary.read_text())
        self.assertFalse(self.scratch.exists())
        result_line = log.getvalue().splitlines()[0]
        self.assertTrue(result_line.startswith("publication_result="))
        self.assertEqual(json.loads(result_line.removeprefix("publication_result=")),
                         result.summary() | {"notification": result.notification()})
        self.assertNotIn("opaque response", log.getvalue())

    def test_result_log_survives_step_output_write_failure(self):
        env = self.env | {"GITHUB_OUTPUT": str(self.summary / "missing")}
        with patch.dict(os.environ, env, clear=True), patch.object(
                publication_orchestration, "publish", return_value=published("gameshell")), \
                redirect_stdout(io.StringIO()) as log:
            self.assertEqual(workflow.main("publish", str(self.scratch)), 0)
        self.assertEqual(log.getvalue().splitlines()[0],
                         "publication_result=" + (self.scratch / "result.json").read_text().rstrip("\n"))
        self.assertIn("Could not set the structured publication step output", log.getvalue())

    def test_invalid_or_oversized_evidence_is_not_logged_and_preserves_exit(self):
        cases = (("opaque subprocess diagnostics\n", 1), ("x" * 100 + "\n", 0),
                 ('{"unexpected": "opaque subprocess diagnostics"}\n', 1))
        for content, code in cases:
            with self.subTest(code=code, length=len(content)):
                def run_publisher(*, output, **kwargs):
                    output.write(content)
                    return code

                with patch.dict(os.environ, self.env, clear=True), patch.object(workflow, "RESULT_LIMIT", 64), \
                        patch.object(workflow, "run_publisher", run_publisher), redirect_stdout(io.StringIO()) as log:
                    self.assertEqual(workflow.main("publish", str(self.scratch)), code)
                self.assertEqual(log.getvalue(), "::warning::Structured publication result unavailable\n")
                self.assertFalse(self.outputs.exists())
                (self.scratch / "result.json").unlink()

    def test_missing_and_malformed_result_fall_back(self):
        result = self.scratch / "result.json"
        valid = published()
        for evidence in (None, "", "{\n", "{}\n", json.dumps(valid.summary()) + "\n", json.dumps(
                valid.summary() | {"notification": {"title": "untrusted", "message": "untrusted"}}) + "\n"):
            with self.subTest(evidence=evidence):
                if evidence is not None:
                    result.write_text(evidence)
                status, notification = workflow.read_result(self.scratch, "success")
                self.assertFalse(status["publication_verified"])
                self.assertEqual(status["outcome"], "unresolved")
                self.assertIn("result unavailable", notification["message"])
                self.assertNotIn("untrusted", notification["message"])
        with result.open("w") as stream:
            valid.write(stream)
        self.assertEqual(workflow.read_result(self.scratch, "failure")[0]["outcome"], "unresolved")

    def test_pushover_sends_one_form_with_run_link(self):
        env = self.env | {"PUSHOVER_APP_TOKEN": "fixture-token", "PUSHOVER_USER_KEY": "fixture-user"}
        notification = published().notification()
        with patch.dict(os.environ, env, clear=True), patch.object(workflow, "build_opener") as transport:
            transport.return_value.open.return_value = response(b'{"status":1}')
            workflow.notify(notification)
        send = transport.return_value.open
        send.assert_called_once()
        request = send.call_args.args[0]
        self.assertEqual(request.full_url, workflow.PUSHOVER_URL)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(parse_qs(request.data.decode()), {
            "token": ["fixture-token"], "user": ["fixture-user"],
            "title": [notification["title"]], "message": [notification["message"]],
            "url": ["https://github.com/T4T3Z0R/packages/actions/runs/42"], "url_title": ["View publication run"],
        })


if __name__ == "__main__":
    unittest.main()
