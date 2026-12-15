import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response
import zipfile
from copy import deepcopy
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from package_release_contract import CONTRACTS
from package_fingerprint import git
from publication_admission import AdmissionError, admit_publication, recheck_approved_source
from publication_orchestration import run_publisher
from publication_preparation import prepare_publication
from verify_validation_source import SOURCE_METADATA
from publisher_candidate import PreparationError
from publisher_github import (
    API, GRAPHQL_POINT_ALLOWANCE, HTTP_TIMEOUT, MAIN_REF, METADATA_REF, REPO_PATH, REST_FAILURE_RESERVE,
    REST_LIMIT, UPLOAD_LIMIT, BudgetError, GitHub, GraphQLApplicationError, HTTPError,
    MalformedResponse, TransportError,
)

REPO = "T4T3Z0R/packages"
REPOSITORY_ID = 1345506543
RUN_ID = 44989886912
ATTEMPT = 2
ARTIFACT_ID = 3921812911
RESET = 4_100_000_000
OID = "a" * 40
OTHER_OID = "b" * 40
TOKEN = "fixture_token"
ATTEMPT_URL = f"{API}/{REPO_PATH}/actions/runs/{RUN_ID}/attempts/{ATTEMPT}"
JOBS_URL = f"{ATTEMPT_URL}/jobs?per_page=100&page=1"
ARTIFACT_URL = f"{API}/{REPO_PATH}/actions/artifacts/{ARTIFACT_ID}"


def headers(resource="core", *, limit=5000, used=7, remaining=None):
    return {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(limit - used if remaining is None else remaining),
        "X-RateLimit-Used": str(used),
        "X-RateLimit-Reset": str(RESET),
        "X-RateLimit-Resource": resource,
        "X-GitHub-Request-Id": "0F27:DED7:1852387:18D7B0B:672C0000",
    }


def response(url, payload=None, *, status=200, fields=None, body=None):
    message = Message()
    for key, value in (headers() if fields is None else fields).items():
        message[key] = value
    if body is None:
        body = json.dumps(payload).encode()
    result = urllib.response.addinfourl(io.BytesIO(body), message, url, status)
    result.msg = "Test response"
    return result


def set_quota_header(handle, name, value):
    key = f"X-RateLimit-{name}"
    del handle.headers[key]
    if value is not None:
        handle.headers[key] = value


def quota(*, rest_used=7, graphql_used=21, reset=RESET):
    def resource(used):
        return {"limit": 5000, "remaining": 5000 - used, "used": used, "reset": reset}

    return {"resources": {"core": resource(rest_used), "graphql": resource(graphql_used)}}


def main(revision):
    return {"ref": "refs/heads/main", "object": {"sha": revision, "type": "commit"}}


class GitHubTests(unittest.TestCase):
    def setUp(self):
        self.opener = Mock()
        with patch.dict(os.environ, {"GITHUB_TOKEN": TOKEN}):
            self.api = GitHub(opener=self.opener)

    def send(self, payload, *, status=200, fields=None):
        self.opener.open.side_effect = lambda request, timeout: response(
            request.full_url, payload, status=status, fields=fields
        )

    def capacity(self, *, rest_used=7, graphql_used=21):
        self.send(quota(rest_used=rest_used, graphql_used=graphql_used))
        self.api.admit_capacity()

    def commit(self, operation="successor"):
        from publisher_github import METADATA_PATHS

        return self.api.commit_metadata(
            operation, expected_head=OID, message="Publish signed repository metadata",
            additions=[(path, b"a") for path in METADATA_PATHS],
        )

    def test_rest_and_all_rate_headers(self):
        self.send(main(OID))
        self.assertEqual(self.api.admission_get(MAIN_REF), main(OID))
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, f"{API}/{MAIN_REF}")
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("Authorization"), f"Bearer {TOKEN}")
        self.assertEqual(self.opener.open.call_args.kwargs, {"timeout": HTTP_TIMEOUT})
        report = self.api.report()
        self.assertEqual(report["rest_attempts"], 1)
        self.assertEqual(report["graphql_mutation_attempts"], 0)
        self.assertEqual(report["attempts"][0]["rate_limit"], {
            "Limit": 5000, "Remaining": 4993, "Used": 7, "Reset": RESET,
            "Resource": "core",
        })
        self.assertEqual(report["rest_effective_remaining"], 993)
        self.assertNotIn(TOKEN, repr(report))

    def test_http_error_retains_status_body_and_quota(self):
        fields = headers(used=1000)
        handle = response(f"{API}/{MAIN_REF}", {"message": "Rate limited"}, status=429, fields=fields)
        self.opener.open.side_effect = urllib.error.HTTPError(
            handle.url, 429, "Rate limited", handle.headers, handle,
        )
        with self.assertRaises(HTTPError) as error:
            self.api.admission_get(MAIN_REF)
        self.assertEqual(error.exception.response.json_object(), {"message": "Rate limited"})
        attempt = self.api.report()["attempts"][0]
        self.assertEqual(attempt["status"], 429)
        self.assertEqual(attempt["rate_limit"], {
            "Limit": 5000, "Remaining": 4000, "Used": 1000,
            "Reset": RESET, "Resource": "core",
        })
        self.assertEqual(self.api.report()["rest_attempts"], 1)

    def test_missing_and_malformed_quota_headers(self):
        self.send(main(OID), fields={
            "X-RateLimit-Remaining": "-3",
            "X-RateLimit-Reset": "tomorrow",
            "X-RateLimit-Resource": "malformed resource",
        })
        self.api.admission_get(MAIN_REF)
        self.assertEqual(self.api.report()["attempts"][0]["rate_limit"], {
            "Limit": "missing", "Remaining": "malformed", "Used": "missing",
            "Reset": "malformed", "Resource": "malformed",
        })
        self.assertIsNone(self.api.report()["rest_effective_remaining"])
        with self.assertRaises(BudgetError):
            self.api.require_forward()

    def test_invalid_read_quota_revokes_previous_rest_capacity(self):
        for field, value in (("Remaining", None), ("Remaining", "invalid"),
                             ("Remaining", "5000"), ("Resource", "search"),
                             ("Reset", "1"), ("Reset", str(RESET - 1))):
            with self.subTest(field=field, value=value):
                self.setUp()
                self.capacity()
                fields = headers()
                if value is None:
                    del fields[f"X-RateLimit-{field}"]
                else:
                    fields[f"X-RateLimit-{field}"] = value
                self.send(main(OID), fields=fields)
                self.assertEqual(self.api.get(MAIN_REF), main(OID))
                self.assertIsNone(self.api.report()["rest_effective_remaining"])
                for recovery in (False, True):
                    with self.assertRaises(BudgetError):
                        self.api.get(METADATA_REF, recovery=recovery)
                self.assertEqual(self.opener.open.call_count, 2)

    def test_missing_and_malformed_capacity_resources_fail_closed(self):
        for record in ({}, {"limit": True, "used": 0, "remaining": 1000, "reset": RESET}):
            with self.subTest(record=record):
                self.setUp()
                snapshot = quota()
                snapshot["resources"]["graphql"] = record
                self.send(snapshot)
                with self.assertRaises(MalformedResponse):
                    self.api.admit_capacity()

    def test_expired_quota_fails_closed(self):
        self.send(quota(reset=1), fields={})
        with self.assertRaises(BudgetError):
            self.api.admit_capacity()

    def test_malformed_json_response_is_distinct(self):
        self.opener.open.side_effect = lambda request, timeout: response(
            request.full_url, body=b"this is not JSON",
        )
        with self.assertRaises(MalformedResponse) as error:
            self.api.admission_get(MAIN_REF)
        self.assertEqual(error.exception.response.attempt.status, 200)

    def test_lost_body_retains_response_metadata(self):
        fields = {**headers(), "Content-Length": "1000"}
        self.opener.open.side_effect = lambda request, timeout: response(
            request.full_url, main(OID), fields=fields,
        )
        with self.assertRaises(TransportError) as error:
            self.api.admission_get(MAIN_REF)
        self.assertEqual(error.exception.response.attempt.status, 200)
        self.assertEqual(self.api.report()["attempts"][0]["rate_limit"]["Resource"], "core")

    def test_forward_get_preserves_recovery_and_failed_attempts_count(self):
        self.capacity()
        self.opener.open.side_effect = TimeoutError(TOKEN)
        with self.assertRaises(TransportError) as error:
            self.api.get(METADATA_REF)
        self.assertNotIn(TOKEN, str(error.exception))
        self.assertIsNone(self.api.report()["attempts"][-1]["status"])
        self.send({})
        for _ in range(REST_LIMIT - REST_FAILURE_RESERVE - 2):
            self.api.get(METADATA_REF)
        with self.assertRaises(BudgetError):
            self.api.get(METADATA_REF)
        self.assertEqual(self.opener.open.call_count, REST_LIMIT - REST_FAILURE_RESERVE)
        self.opener.open.side_effect = TimeoutError("recovery request timeout")
        with self.assertRaises(TransportError):
            self.api.get(METADATA_REF, recovery=True)
        self.send({})
        for _ in range(REST_FAILURE_RESERVE - 1):
            self.api.get(METADATA_REF, recovery=True)
        with self.assertRaises(BudgetError):
            self.api.get(METADATA_REF, recovery=True)
        self.assertEqual(self.opener.open.call_count, REST_LIMIT)
        self.assertEqual(self.api.report()["rest_attempts"], REST_LIMIT)
        self.assertEqual(self.api.report()["recovery_rest_attempts"], REST_FAILURE_RESERVE)

    def test_initial_reads_are_single_use_and_forward_is_explicit(self):
        self.send(main(OID))
        with self.assertRaises(BudgetError):
            self.api.get(MAIN_REF)
        with self.assertRaises(BudgetError):
            self.api.get(METADATA_REF, recovery=True)
        self.api.admission_get(MAIN_REF)
        with self.assertRaises(BudgetError):
            self.api.admission_get(MAIN_REF)
        self.capacity()
        with self.assertRaises(BudgetError):
            self.api.admission_get(f"{REPO_PATH}/actions/artifacts/123")
        with self.assertRaises(BudgetError):
            self.api.admit_capacity()
        self.assertEqual(self.opener.open.call_count, 2)

    def test_graphql_success_and_separate_usage(self):
        self.capacity(graphql_used=21)
        self.assertEqual(self.api.report()["graphql_reported_used"], 21)
        self.send({"data": {"createCommitOnBranch": {"commit": {"oid": OTHER_OID}}}},
                  fields=headers("graphql", used=24))
        self.assertEqual(self.commit(), OTHER_OID)
        self.assertEqual(self.commit("restoration"), OTHER_OID)
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, f"{API}/graphql")
        self.assertEqual(request.get_method(), "POST")
        payload = json.loads(request.data)
        self.assertEqual(payload["variables"]["input"]["expectedHeadOid"], OID)
        self.assertEqual(payload["variables"]["input"]["branch"], {
            "repositoryNameWithOwner": REPO, "branchName": "repo-metadata",
        })
        report = self.api.report()
        self.assertEqual(report["rest_attempts"], 1)
        self.assertEqual(report["graphql_mutation_attempts"], 2)
        self.assertEqual(report["graphql_reported_used"], 24)
        self.assertEqual(report["attempts"][1]["rate_limit"]["Used"], 24)
        self.assertEqual(report["graphql_effective_remaining"],
                         1000 - 21 - 2 * GRAPHQL_POINT_ALLOWANCE)
        with self.assertRaises(BudgetError):
            self.commit()
        with self.assertRaises(BudgetError):
            self.commit("restoration")
        self.assertEqual(self.opener.open.call_count, 3)

    def test_invalid_mutation_quota_keeps_commit_receipt_and_blocks_restoration_write(self):
        for resource, remaining in ((None, "4993"), ("graphql", "invalid")):
            with self.subTest(resource=resource, remaining=remaining):
                self.setUp()
                self.capacity()
                fields = headers("graphql")
                if resource is None:
                    del fields["X-RateLimit-Resource"]
                fields["X-RateLimit-Remaining"] = remaining
                self.send({"data": {"createCommitOnBranch": {"commit": {"oid": OTHER_OID}}}}, fields=fields)
                self.assertEqual(self.commit(), OTHER_OID)
                self.send(main(OTHER_OID))
                self.assertEqual(self.api.get(METADATA_REF, recovery=True), main(OTHER_OID))
                with self.assertRaises(BudgetError):
                    self.commit("restoration")
                report = self.api.report()
                self.assertEqual(report["graphql_mutation_attempts"], 1)
                self.assertIsNone(report["graphql_effective_remaining"])
                self.assertEqual(report["attempts"][1]["status"], 200)
                self.assertEqual(report["attempts"][1]["request_id"], fields["X-GitHub-Request-Id"])
                self.assertEqual(self.opener.open.call_count, 3)

    def test_graphql_application_error_consumes_successor_allocation(self):
        self.capacity()
        errors = {"errors": [{"type": "STALE_DATA", "message": "expected branch head changed"}]}
        self.send(errors, fields=headers("graphql", used=24))
        with self.assertRaises(GraphQLApplicationError) as error:
            self.commit()
        self.assertEqual(error.exception.response.json_object(), errors)
        with self.assertRaises(BudgetError):
            self.commit()
        self.assertEqual(self.opener.open.call_count, 2)

    def test_malformed_graphql_response_consumes_attempt(self):
        self.capacity()
        self.send({"data": {"createCommitOnBranch": None}}, fields=headers("graphql"))
        with self.assertRaises(MalformedResponse):
            self.commit()
        self.assertEqual(self.api.report()["graphql_mutation_attempts"], 1)

    def test_lost_successor_response_preserves_one_restoration(self):
        self.capacity(graphql_used=1000 - 2 * GRAPHQL_POINT_ALLOWANCE)
        with self.assertRaises(BudgetError):
            self.commit("restoration")
        self.opener.open.side_effect = TimeoutError("connection timed out")
        with self.assertRaises(TransportError):
            self.commit()
        with self.assertRaises(BudgetError):
            self.commit()
        self.assertEqual(self.opener.open.call_count, 2)
        self.assertEqual(self.api.report()["graphql_effective_remaining"], GRAPHQL_POINT_ALLOWANCE)
        self.assertEqual(self.api.report()["graphql_reported_used"], 1000 - 2 * GRAPHQL_POINT_ALLOWANCE)
        self.send({"data": {"createCommitOnBranch": {"commit": {"oid": OTHER_OID}}}},
                  fields=headers("graphql", used=995))
        self.assertEqual(self.commit("restoration"), OTHER_OID)
        self.assertEqual(self.api.report()["graphql_effective_remaining"], 0)

    def test_lost_restoration_response_consumes_final_attempt(self):
        self.capacity()
        self.opener.open.side_effect = TimeoutError("connection timed out")
        for operation in ("successor", "restoration"):
            with self.assertRaises(TransportError):
                self.commit(operation)
            with self.assertRaises(BudgetError):
                self.commit(operation)
        self.assertEqual(self.opener.open.call_count, 3)

    def test_forward_checks_reserve_even_with_higher_reported_limits(self):
        self.capacity()
        self.api.require_forward(rest_attempts=REST_LIMIT - 1 - REST_FAILURE_RESERVE)
        with self.assertRaises(BudgetError):
            self.api.require_forward(rest_attempts=REST_LIMIT - REST_FAILURE_RESERVE)
        self.send(main(OID), fields=headers(used=1000 - REST_FAILURE_RESERVE))
        self.api.get(MAIN_REF)
        self.api.require_forward()
        with self.assertRaises(BudgetError):
            self.api.get(METADATA_REF)
        with self.assertRaises(BudgetError):
            self.api.upload_asset(123, "package.pkg.tar.zst", b"bytes")
        self.assertEqual(self.opener.open.call_count, 2)

    def test_rest_response_cannot_change_graphql_quota(self):
        self.capacity(graphql_used=21)
        self.send(main(OID), fields=headers("graphql", used=998))
        self.api.get(MAIN_REF)
        self.assertEqual(self.api.report()["graphql_effective_remaining"], 979)
        self.assertEqual(self.api.report()["graphql_reported_used"], 21)

    def test_uploads_use_fixed_endpoint_and_have_separate_ceiling(self):
        self.capacity()
        self.send({"id": 456}, status=201)
        for _ in range(UPLOAD_LIMIT):
            self.api.upload_asset(123, "package-name+1.pkg.tar.zst", b"bytes")
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, f"https://uploads.github.com/{REPO_PATH}"
                         "/releases/123/assets?name=package-name%2B1.pkg.tar.zst")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Content-type"), "application/octet-stream")
        with self.assertRaises(BudgetError):
            self.api.upload_asset(123, "other.pkg.tar.zst", b"bytes")
        self.assertEqual(self.api.report()["upload_attempts"], UPLOAD_LIMIT)
        self.assertEqual(self.api.report()["rest_attempts"], 1 + UPLOAD_LIMIT)

    def test_unauthorized_endpoints_never_send_credentials(self):
        for endpoint in (
            f"https://api.github.com/{MAIN_REF}", f"//api.github.com/{MAIN_REF}",
            "https://release-assets.githubusercontent.com/x",
            "repos/OtherOwner/packages/git/ref/heads/main",
            f"{REPO_PATH}/actions/artifacts/1/zip", f"{MAIN_REF}?foo=bar",
            "graphql", f"{REPO_PATH}/git/ref/heads/%2e%2e",
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                self.api.get(endpoint)
        with self.assertRaises(ValueError):
            self.api.upload_asset(123, "../escape", b"bytes")
        self.opener.open.assert_not_called()
        self.assertEqual(self.api.report()["rest_attempts"], 0)

    def test_authenticated_redirects_are_refused_by_real_opener(self):
        for target in (f"{API}/{MAIN_REF}", "https://release-assets.githubusercontent.com/fake"):
            with self.subTest(target=target):
                handler = Mock(side_effect=lambda request: response(
                    request.full_url, {"message": "Moved"}, status=302,
                    fields={**headers(), "Location": target},
                ))
                with patch.object(urllib.request.HTTPSHandler, "https_open", handler):
                    with patch.dict(os.environ, {"GITHUB_TOKEN": TOKEN}):
                        api = GitHub()
                    with self.assertRaises(HTTPError) as error:
                        api.admission_get(MAIN_REF)
                self.assertEqual(error.exception.response.attempt.status, 302)
                self.assertEqual(handler.call_count, 1)
                self.assertEqual(api.report()["rest_attempts"], 1)

    def test_graphql_post_redirect_cannot_replay_the_mutation(self):
        def serve(request):
            if request.full_url == f"{API}/rate_limit":
                return response(request.full_url, quota())
            return response(request.full_url, {}, status=307, fields={
                **headers("graphql"), "Location": f"{API}/graphql",
            })

        handler = Mock(side_effect=serve)
        with patch.object(urllib.request.HTTPSHandler, "https_open", handler):
            with patch.dict(os.environ, {"GITHUB_TOKEN": TOKEN}):
                self.api = GitHub()
            self.api.admit_capacity()
            with self.assertRaises(HTTPError):
                self.commit()
        self.assertEqual(handler.call_count, 2)
        self.assertEqual(self.api.report()["graphql_mutation_attempts"], 1)

    def test_builtin_token_is_required(self):
        with patch.dict(os.environ, {"GH_TOKEN": TOKEN}, clear=True):
            with self.assertRaisesRegex(ValueError, "GITHUB_TOKEN"):
                GitHub(opener=self.opener)


class AdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.root = Path(cls.workspace.name) / "checkout"
        subprocess.run(["git", "clone", "-q", "--shared", str(ROOT), str(cls.root)],
                       check=True, capture_output=True)
        manifest_path = Path("arch/packages/manifest.json")
        shutil.copyfile(ROOT / manifest_path, cls.root / manifest_path)
        subprocess.run(["git", "-C", str(cls.root), "add", str(manifest_path)], check=True)
        subprocess.run(["git", "-C", str(cls.root), "-c", "user.name=Test",
                        "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
                        "commit", "--allow-empty", "-qm", "Admitted source fixture"], check=True)
        cls.revision = subprocess.check_output(
            ["git", "-C", str(cls.root), "rev-parse", "HEAD"], text=True,
        ).strip()

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.archive = self.scratch / "candidate.zip"
        with zipfile.ZipFile(self.archive, "w") as output:
            output.writestr("candidate/package.pkg.tar.zst", b"unsigned fixture")
            output.writestr("evidence/package-SHA256SUMS", b"fixture evidence")
        self.event_file = self.scratch / "event.json"
        self.opener = Mock()
        self.opener.open.side_effect = self.serve
        with patch.dict(os.environ, {"GITHUB_TOKEN": TOKEN}):
            self.api = GitHub(opener=self.opener)
        self.configure("broot")

    def configure(self, package):
        self.package = package
        contract = CONTRACTS[package]
        self.workflow = f".github/workflows/{contract.workflow}"
        repo = {"full_name": REPO, "id": REPOSITORY_ID}
        self.environ = {
            "GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_EVENT_PATH": str(self.event_file),
            "GITHUB_REF": "refs/heads/main", "GITHUB_WORKFLOW_SHA": self.revision,
            "GITHUB_WORKFLOW_REF": f"{REPO}/{self.workflow}@refs/heads/main",
            "GITHUB_SHA": self.revision, "GITHUB_RUN_ID": str(RUN_ID),
            "GITHUB_RUN_ATTEMPT": str(ATTEMPT),
        }
        manifest = json.loads((self.root / "arch/packages/manifest.json").read_text())
        self.source = manifest["packages"][package]["source_ref"]
        self.inputs = {"publish": True, "expected_revision": self.revision}
        steps = [{"name": "Upload unsigned candidate and evidence", "conclusion": "success",
                  "status": "completed"}]
        if contract.recipe_style == "generated":
            if package == "noctalia-greeter-t4t3z0r":
                self.inputs["source_tag"] = self.source
            else:
                self.inputs["source_ref"] = self.source
            steps.insert(0, {"name": "Verify selected manifest source", "conclusion": "success",
                             "status": "completed"})
        self.event = {"ref": "refs/heads/main", "workflow": self.workflow,
                      "repository": dict(repo), "inputs": {**self.inputs, "publish": "true"}}
        self.run = {
            "id": RUN_ID, "run_attempt": ATTEMPT, "head_sha": self.revision,
            "head_branch": "main", "event": "workflow_dispatch", "status": "in_progress",
            "conclusion": None, "path": f"{self.workflow}@main", "workflow_id": 33449818,
            "repository": dict(repo), "head_repository": dict(repo),
        }
        self.job = {
            "id": 99180889, "run_id": RUN_ID, "run_attempt": ATTEMPT,
            "head_sha": self.revision, "head_branch": "main", "name": contract.validation_job,
            "status": "completed", "conclusion": "success", "steps": steps,
        }
        self.jobs = {"total_count": 1, "jobs": [self.job]}
        self.artifact = {
            "id": ARTIFACT_ID, "name": f"{package}-{RUN_ID}-{ATTEMPT}-candidate",
            "size_in_bytes": self.archive.stat().st_size, "expired": False,
            "digest": f"sha256:{hashlib.sha256(self.archive.read_bytes()).hexdigest()}",
            "workflow_run": {"id": RUN_ID, "repository_id": REPOSITORY_ID,
                             "head_repository_id": REPOSITORY_ID, "head_branch": "main",
                             "head_sha": self.revision},
        }
        self.main = main(self.revision)
        self.quota = quota()

    def serve(self, request, timeout):
        result = {
            ATTEMPT_URL: self.run, JOBS_URL: self.jobs, ARTIFACT_URL: self.artifact,
            f"{API}/{MAIN_REF}": self.main, f"{API}/rate_limit": self.quota,
        }[request.full_url]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(timeout, HTTP_TIMEOUT)
        return response(request.full_url, result)

    def admit(self, **kwargs):
        self.reset_client()
        self.event_file.write_text(json.dumps(self.event))
        options = dict(root=self.root, package=self.package, inputs=self.inputs,
                       environ=self.environ, archive=self.archive,
                       selected_source=self.source, artifact_id=ARTIFACT_ID)
        return admit_publication(self.api, **(options | kwargs))

    def test_fixed_and_generated_publication_admission_for_all_registered_families(self):
        for package in CONTRACTS:
            with self.subTest(package=package):
                self.configure(package)
                approved = self.admit()
                self.assertEqual((approved.revision, approved.selected_source),
                                 (self.revision, self.source))
                self.assertEqual((approved.run_attempt, approved.artifact_id), (ATTEMPT, ARTIFACT_ID))
                self.assertEqual(approved.artifact_digest, self.artifact["digest"])
                self.assertEqual(self.api.report()["rest_attempts"], 5)
                self.assertEqual(self.api.report()["graphql_mutation_attempts"], 0)

    def test_generated_manual_inputs_must_match_approved_commit(self):
        for package in ("gameshell", "noctalia-custom"):
            with self.subTest(package=package):
                self.configure(package)
                self.inputs["source_ref"] = "latest" if package == "gameshell" else "a" * 40
                self.event["inputs"]["source_ref"] = self.inputs["source_ref"]
                self.event_file.write_text(json.dumps(self.event))
                with self.assertRaisesRegex(AdmissionError, "differs from approved source"):
                    self.admit()
                self.opener.open.assert_not_called()

    def test_generated_admission_requires_all_valid_source_metadata_before_api_calls(self):
        for package, fields in SOURCE_METADATA.items():
            self.configure(package)
            original = json.loads((self.root / "arch/packages/manifest.json").read_text())
            for removal in (True, False):
                with self.subTest(package=package, missing=removal):
                    manifest = deepcopy(original)
                    config = manifest["packages"][package]
                    if removal:
                        for field in fields:
                            del config[field]
                    else:
                        config[fields[0]] = None

                    def read(root, *args):
                        if args == ("show", f"{self.revision}:arch/packages/manifest.json"):
                            return json.dumps(manifest)
                        return git(root, *args)

                    with patch("publication_admission.git", side_effect=read):
                        with self.assertRaisesRegex(ValueError, f"invalid {fields[0]}"):
                            self.admit()
                    self.opener.open.assert_not_called()

    def reset_client(self):
        self.opener.reset_mock()
        with patch.dict(os.environ, {"GITHUB_TOKEN": TOKEN}):
            self.api = GitHub(opener=self.opener)

    def test_incorrect_runner_repository_name_id_workflow_or_event(self):
        for field, bad in {
            "GITHUB_REPOSITORY": "T4T3Z0R/impostor",
            "GITHUB_REPOSITORY_ID": "1345506544",
            "GITHUB_WORKFLOW_REF": f"{REPO}/.github/workflows/publish-other.yml@refs/heads/main",
            "GITHUB_EVENT_NAME": "pull_request",
        }.items():
            with self.subTest(field=field), self.assertRaises(AdmissionError):
                self.admit(environ=self.environ | {field: bad})
        with self.assertRaises(AdmissionError):
            self.admit(package="unregistered")
        self.opener.open.assert_not_called()

    def test_incorrect_event_or_remote_repository_identity(self):
        for identity in ({"full_name": REPO, "id": str(REPOSITORY_ID)},
                         {"full_name": REPO.lower(), "id": REPOSITORY_ID}):
            with self.subTest(identity=identity):
                with self.assertRaisesRegex(AdmissionError, "repository identity"):
                    self.event["repository"] = identity
                    self.admit()
                self.configure("broot")
                with self.assertRaisesRegex(AdmissionError, "repository identity"):
                    self.run["head_repository"] = identity
                    self.admit()
                self.configure("broot")

    def test_missing_false_and_wrong_type_publish(self):
        for inputs in ({}, {"publish": False}, {"publish": "true"}, {"publish": 1}):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(AdmissionError, "boolean"):
                self.admit(inputs=inputs | {"expected_revision": self.revision})
        self.event["inputs"].pop("publish")
        with self.assertRaisesRegex(AdmissionError, "Dispatch inputs"):
            self.admit()
        self.opener.open.assert_not_called()

    def test_incorrect_source_branch_revision_and_checkout(self):
        for field, bad in {
            "GITHUB_REF": "refs/heads/feature", "GITHUB_SHA": OTHER_OID,
            "GITHUB_WORKFLOW_SHA": OTHER_OID,
        }.items():
            with self.subTest(field=field), self.assertRaises(AdmissionError):
                self.admit(environ=self.environ | {field: bad})
        with self.assertRaisesRegex(AdmissionError, "explicit infrastructure revision"):
            self.admit(inputs={"publish": True})
        with self.assertRaisesRegex(AdmissionError, "checkout"):
            self.admit(root=self.scratch)
        self.opener.open.assert_not_called()

    def test_dirty_checkout_fails_before_requests(self):
        untracked = self.root / "unexpected.txt"
        untracked.write_text("untracked")
        try:
            with self.assertRaisesRegex(AdmissionError, "clean"):
                self.admit()
        finally:
            untracked.unlink()
        self.opener.open.assert_not_called()

    def test_production_main_must_match_during_admission_and_final_recheck(self):
        self.main = main(OTHER_OID)
        with self.assertRaisesRegex(AdmissionError, "Production main"):
            self.admit()
        self.main = main(self.revision)
        approved = self.admit()
        recheck_approved_source(self.api, approved)
        self.main = main(OTHER_OID)
        with self.assertRaisesRegex(AdmissionError, "Production main"):
            recheck_approved_source(self.api, approved)
        self.assertEqual(self.api.report()["graphql_mutation_attempts"], 0)

    def test_wrong_run_branch_attempt_workflow_or_status(self):
        for field, bad in {
            "head_branch": "feature", "head_sha": OTHER_OID, "run_attempt": 1,
            "id": RUN_ID + 1, "path": ".github/workflows/publish-other.yml",
            "event": "push", "status": "completed",
        }.items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.configure("broot")
                self.run[field] = bad
                self.admit()

    def test_wrong_failed_or_incomplete_validation_job(self):
        for field, bad in {
            "head_sha": OTHER_OID, "run_attempt": 1, "run_id": RUN_ID + 1,
            "name": "Some unsigned job", "status": "in_progress", "conclusion": "failure",
        }.items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.configure("broot")
                self.job[field] = bad
                self.admit()
        self.configure("broot")
        self.jobs["total_count"] = 101
        with self.assertRaisesRegex(ValueError, "Incomplete GitHub API page"):
            self.admit()

    def test_failed_upload_or_generated_source_check_rejects_candidate(self):
        for index in (0, 1):
            with self.subTest(step=index):
                self.configure("noctalia-custom")
                self.job["steps"][index]["conclusion"] = "failure"
                with self.assertRaisesRegex(AdmissionError, "validation source or candidate upload"):
                    self.admit()
        with self.assertRaisesRegex(AdmissionError, "approved manifest"):
            self.admit(selected_source=OTHER_OID)

    def test_wrong_artifact_id_attempt_name_expiration_or_origin(self):
        cases = (
            {"id": ARTIFACT_ID + 1},
            {"name": f"broot-{RUN_ID}-1-candidate"},
            {"expired": True},
            {"digest": None},
            {"workflow_run": {"id": RUN_ID - 1}},
        )
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaisesRegex(AdmissionError, "authorized execution"):
                self.configure("broot")
                self.artifact.update(changes)
                self.admit()

    def test_archive_bytes_must_match_the_remote_artifact(self):
        impostor = self.scratch / "impostor.zip"
        data = self.archive.read_bytes()
        impostor.write_bytes(b"X" + data[1:])
        with self.assertRaisesRegex(AdmissionError, "digest mismatch"):
            self.admit(archive=impostor)
        symlink = self.scratch / "link.zip"
        symlink.symlink_to(self.archive)
        with self.assertRaisesRegex(AdmissionError, "Cannot read"):
            self.admit(archive=symlink)

    def test_preparation_failure_after_admission_does_not_sign_or_mutate(self):
        self.event_file.write_text(json.dumps(self.event))
        sign = Mock()
        public = Mock()
        with self.assertRaisesRegex(PreparationError, "Malformed candidate checksums"):
            with prepare_publication(
                self.api, public, root=self.root, package=self.package, inputs=self.inputs,
                selected_source=self.source, artifact_id=ARTIFACT_ID, archive=self.archive,
                sign=sign, environ=self.environ,
            ):
                self.fail("Invalid candidate was prepared")
        sign.assert_not_called()
        public.get.assert_not_called()
        self.assertEqual(self.api.report()["rest_attempts"], 5)
        self.assertEqual(self.api.report()["upload_attempts"], 0)
        self.assertEqual(self.api.report()["graphql_mutation_attempts"], 0)
        self.assertTrue(all(call.args[0].get_method() == "GET" for call in self.opener.open.call_args_list))

    def test_execution_reports_admission_and_preparation_failures(self):
        for approved in (False, True):
            with self.subTest(approved=approved):
                self.configure("broot")
                self.event_file.write_text(json.dumps(self.event))
                sign = Mock()
                output = io.StringIO()
                self.assertEqual(run_publisher(
                    api=self.api, output=output, root=self.root, package=self.package,
                    inputs=self.inputs if approved else {"publish": False},
                    selected_source=self.source, artifact_id=ARTIFACT_ID, archive=self.archive,
                    sign=sign, environ=self.environ,
                ), 1)
                result = json.loads(output.getvalue())
                self.assertEqual(result["reason"], "candidate_verification_failed" if approved else "admission_rejected")
                self.assertEqual((result["run_id"], result["run_attempt"], result["package"]),
                                 (RUN_ID, ATTEMPT, self.package))
                self.assertEqual(result["approved_revision"], self.revision if approved else None)
                self.assertEqual(result["selected_source"], self.source if approved else None)
                self.assertEqual(result["artifact_id"], ARTIFACT_ID if approved else None)
                self.assertEqual(result["artifact_digest"], self.artifact["digest"] if approved else None)
                self.assertEqual(result["requests"]["rest_attempts"], 5 if approved else 0)
                self.assertFalse(result["publication_verified"])
                self.assertNotIn(TOKEN, output.getvalue())
                self.assertNotIn(str(self.archive), output.getvalue())
                self.assertNotIn("Malformed candidate checksums", output.getvalue())
                sign.assert_not_called()

    def test_insufficient_rate_capacity_at_conservative_service_limit(self):
        for limits in ({"rest_used": 906}, {"graphql_used": 981}):
            with self.subTest(limits=limits), self.assertRaises(BudgetError):
                self.quota = quota(**limits)
                self.admit()


if __name__ == "__main__":
    unittest.main()
