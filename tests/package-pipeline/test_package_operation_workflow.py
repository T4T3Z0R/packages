import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from textwrap import dedent, indent
from unittest.mock import patch

from test_workflow_parity import (
    ARCH_IMAGE, CHECKOUT_REF, PRODUCTION, ROOT, UPLOAD_ARTIFACT_REF, WORKFLOWS,
    fixture_curl, job, run_step, steps,
)

import package_migration_admission as migration
import package_operation_workflow as workflow
import pool_maintenance_admission as maintenance
import publication_recovery as recovery
from package_release_contract import CONTRACTS

ACTION = ROOT / ".github/actions/package-operation/action.yml"
OPERATIONS = {
    "restore": (recovery.RECOVERY_WORKFLOW, recovery.RECOVERY_JOB_NAME, {"restore"},
                {"expected_revision", "expected_current_head", "restoration_source"}),
    "maintain": (maintenance.WORKFLOW, maintenance.JOB_NAME, {"maintain", "delete"},
                 {"expected_revision", "expected_current_head", "family", "historical_revisions"}),
    "migrate": (migration.WORKFLOW, migration.JOB_NAME, {"migrate", "copy", "writers_quiesced"},
                {"expected_revision", "inventory_sha256"}),
}


class RegistrationTests(unittest.TestCase):
    def test_registration_dispatch_and_protection(self):
        shared = ACTION.read_text()
        for key, (path, name, booleans, strings) in OPERATIONS.items():
            with self.subTest(operation=key):
                source = (ROOT / path).read_text()
                trigger = source.split("\njobs:")[0]
                self.assertEqual(re.findall(r"^  ([a-z_]+):$", trigger, re.M), ["workflow_dispatch"])
                self.assertEqual(dict(re.findall(r"^      (\w+):\n        description: [^\n]+\n"
                                                 r"        type: (\w+)$", trigger, re.M)),
                                 {value: "boolean" for value in booleans} | {value: "string" for value in strings})
                protected = job(source, key)
                for declaration in (
                    f"    name: {name}\n",
                    "github.event_name == 'workflow_dispatch' &&\n",
                    "github.ref == 'refs/heads/main' &&\n",
                    f"inputs.{key} == true\n",
                    "    environment:\n      name: arch-repo-publish\n",
                    "    permissions:\n      actions: read\n      contents: write\n",
                    "    timeout-minutes: 120\n",
                    f"      image: {ARCH_IMAGE}\n",
                    "        run: pacman -Syu --noconfirm --needed git gnupg python libarchive zstd\n",
                    f"        uses: {CHECKOUT_REF}\n",
                    "          ref: ${{ github.sha }}\n",
                    "          clean: true\n",
                    "          persist-credentials: false\n",
                    "        uses: ./.github/actions/package-operation\n",
                    f"          operation: {key}\n",
                    "          workflow-inputs: ${{ toJSON(inputs) }}\n",
                ):
                    self.assertIn(declaration, protected)
                self.assertEqual(set(re.findall(r"secrets\.([A-Z_]+)", source)),
                                 {"PUSHOVER_APP_TOKEN", "PUSHOVER_USER_KEY"})
                self.assertNotIn("ARCH_REPO_SIGNING", source + shared)
                self.assertNotIn("historical_revision:", trigger)
        self.assertRegex((ROOT / maintenance.WORKFLOW).read_text(), r"(?s)historical_revisions:.*default: '\[\]'")
        self.assertRegex((ROOT / migration.WORKFLOW).read_text(), r"(?m)^      inventory_sha256:\n        description: [^\n]+\n        type: string\n        required: true$")
        self.assertIn('mktemp -d /tmp/packages-operation.XXXXXXXX', shared)
        self.assertIn("umask 077", shared)
        self.assertIn("TMPDIR: ${{ steps.scratch.outputs.directory }}", shared)
        exports = shared.split("\noutputs:\n", 1)[1].split("\nruns:", 1)[0]
        self.assertEqual(re.findall(r"^  ([\w-]+):$", exports, re.M),
                         ["approval-inventory"])

    def test_all_protected_jobs_share_serialization_and_legacy_paths(self):
        publishers = {f".github/workflows/{contract.workflow}": "publish" for contract in CONTRACTS.values()}
        production_paths = set(subprocess.check_output(
            ["git", "ls-tree", "--name-only", "-r", PRODUCTION, ".github/workflows"], cwd=ROOT, text=True
        ).splitlines())
        legacy = {path for path in production_paths if Path(path).name.startswith("publish-")}
        self.assertEqual(set(publishers), legacy)
        self.assertEqual(len(legacy), 13)
        retired_maintenance = ".github/workflows/maintain-package-history.yml"
        self.assertIn(retired_maintenance, production_paths)
        self.assertEqual(migration.LEGACY_WRITERS, legacy | {retired_maintenance})
        self.assertFalse((ROOT / retired_maintenance).exists())
        protected_jobs = publishers | {path: key for key, (path, *_) in OPERATIONS.items()}
        for path, key in protected_jobs.items():
            self.assertIn("    concurrency:\n      group: arch-repo-publish\n"
                          "      cancel-in-progress: false\n      queue: max\n", job((ROOT / path).read_text(), key))

    def test_migration_evidence_and_ci_registration(self):
        source = (ROOT / migration.WORKFLOW).read_text()
        self.assertIn("    timeout-minutes: 120", source)
        self.assertIn("        timeout-minutes: 5", source)
        self.assertIn("        timeout-minutes: 2", source)
        self.assertIn("        continue-on-error: true\n        timeout-minutes: 1\n"
                      f"        uses: {UPLOAD_ARTIFACT_REF}\n", source)
        self.assertIn("path: ${{ steps.operation.outputs.approval-inventory }}", source)
        workflow = (WORKFLOWS / "test-package-pipeline.yml").read_text()
        self.assertNotIn("\n  push:\n", workflow)
        before, pull_request = workflow.split("  pull_request:\n", 1)
        pull_request = pull_request.split("\npermissions:\n", 1)[0]
        for path in [".github/actions/package-operation/**", ".github/actions/publish-package/**",
                     *(value[0] for value in OPERATIONS.values())]:
            self.assertEqual(before.count(f'- "{path}"'), 0)
            self.assertEqual(pull_request.count(f'- "{path}"'), 1)
        self.assertIn("test_package_operation_workflow.py", workflow)

    def test_early_failure_reports_unresolved_without_checkout(self):
        for key, (path, *_) in OPERATIONS.items():
            protected = steps(job((ROOT / path).read_text(), key))
            fallback = protected["Report protected operation setup failure"]
            self.assertIn("failure() && !cancelled() && steps.operation.outcome == 'skipped'", fallback)
            self.assertIn("(steps.setup.outcome == 'failure' || steps.checkout.outcome == 'failure')", fallback)
            self.assertIn("continue-on-error: true", fallback)
            self.assertIn("working-directory: /tmp", fallback)
            for stage, status in (("dependency installation", "200"), ("infrastructure checkout", "500"),
                                  ("infrastructure checkout", None)):
                with self.subTest(key=key, stage=stage, status=status), tempfile.TemporaryDirectory() as directory:
                    scratch = Path(directory)
                    env = fixture_curl(scratch) | {
                        "FAILED_SETUP_STEP": stage, "HTTP_STATUS": status or "",
                        "OPERATION_TITLE": workflow.TITLES[key], "GITHUB_OUTPUT": str(scratch / "output"),
                    }
                    if status is None:
                        (scratch / "curl").unlink()
                    result = run_step(fallback, scratch, env)
                    self.assertEqual(result.returncode, int(status == "500"), result.stderr)
                    self.assertIn('"outcome":"unresolved"', result.stdout)
                    self.assertIn("exit_status=unavailable", result.stdout)
                    self.assertFalse((scratch / "output").exists())
                    self.assertIn(f"result is unavailable because {stage} failed", result.stdout)
                    self.assertNotIn("fixture-token", result.stdout + result.stderr)
                    if status is None:
                        self.assertIn("notification unavailable", result.stdout)
                        self.assertFalse((scratch / "calls").exists())
                    else:
                        self.assertEqual((scratch / "calls").read_text().count("api.pushover.net"), 1)


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(subprocess.check_output(["mktemp", "-d", "/tmp/packages-operation.XXXXXXXX"],
                                                    text=True).strip())
        self.addCleanup(shutil.rmtree, self.scratch)
        self.env = {"GITHUB_OUTPUT": str(self.scratch / "output"),
                    "GITHUB_STEP_SUMMARY": str(self.scratch / "summary"),
                    "OPERATION_STATUS": "success", "OPERATION_EXIT": "0"}

    def test_exact_callable_handoff_and_nomination_order(self):
        revision, head = "a" * 40, "2" * 40
        cases = (
            ("restore", "run_operator_recovery", {"restore": True, "expected_revision": revision,
                                                 "expected_current_head": head, "restoration_source": "3" * 40}, None),
            ("maintain", "run_maintenance", {"maintain": True, "delete": False, "expected_revision": revision,
                                            "expected_current_head": head, "family": "ghostty"}, []),
            ("maintain", "run_maintenance", {"maintain": True, "delete": True, "expected_revision": revision,
                                            "expected_current_head": head, "family": "ghostty"}, ["f" * 40, "1" * 40]),
            ("migrate", "run_migration", {"migrate": True, "copy": False, "writers_quiesced": False,
                                         "expected_revision": revision, "inventory_sha256": "inspection-only"}, None),
            ("migrate", "run_migration", {"migrate": True, "copy": True, "writers_quiesced": True,
                                         "expected_revision": revision, "inventory_sha256": "b" * 64}, None),
        )
        for key, callable_name, fields, nominations in cases:
            with self.subTest(key=key, fields=fields), tempfile.TemporaryDirectory() as directory:
                inputs = dict(fields)
                expected = dict(fields)
                if nominations is not None:
                    expected["historical_revisions"] = nominations
                    if nominations:
                        inputs["historical_revisions"] = json.dumps(nominations)
                with patch.dict(os.environ, WORKFLOW_INPUTS=json.dumps(inputs)), \
                        patch.object(workflow, callable_name, return_value=7) as invoke:
                    self.assertEqual(workflow.run(key, Path(directory)), 7)
                arguments = invoke.call_args.kwargs
                self.assertEqual(arguments.pop("root"), ROOT)
                self.assertEqual(arguments.pop("inputs"), expected)
                self.assertTrue(arguments.pop("output").closed)
                if key != "restore":
                    self.assertTrue(arguments.pop("plan_output").closed)
                if key == "migrate":
                    inventory_output = arguments.pop("inventory_output")
                    if inputs["copy"]:
                        self.assertIsNone(inventory_output)
                    else:
                        self.assertTrue(inventory_output.closed)
                self.assertFalse(arguments)

    def result(self, key, value):
        path = self.scratch / "result.json"
        with path.open("w") as output:
            value.write(output)
        return json.loads(path.read_bytes())

    def test_accepted_result_profiles_and_process_outcome(self):
        oid = "a" * 40
        cases = (
            ("restore", workflow.PublicationResult(operation="operator_restoration", outcome="predecessor_restored",
                                                   recovery="verified", restored=oid, observed_head=oid,
                                                   public_head=oid, public_converged=True), "success"),
            ("restore", workflow.PublicationResult(operation="operator_restoration", outcome="restoration_failed",
                                                   recovery="failed"), "failure"),
            ("maintain", workflow.MaintenanceResult(outcome="verified_noop", plan={}, mode="inspect"), "success"),
            ("maintain", workflow.MaintenanceResult(outcome="verified_completion", plan={}, mode="delete"), "success"),
            ("maintain", workflow.MaintenanceResult(outcome="partial_maintenance"), "failure"),
            ("migrate", workflow.MigrationResult(outcome="inspection", mode="inspect", plan={}), "success"),
            ("migrate", workflow.MigrationResult(outcome="verified_completion", mode="copy", plan={}), "success"),
            ("migrate", workflow.MigrationResult(outcome="already_migrated", mode="copy", plan={}), "success"),
            ("migrate", workflow.MigrationResult(outcome="uncertain"), "failure"),
        )
        for key, result, status in cases:
            with self.subTest(key=key, outcome=result.outcome):
                expected = self.result(key, result)
                if key == "restore":
                    self.assertIs(expected["publication_verified"], False)
                self.assertEqual(workflow.completion(key, self.scratch, status)[1], expected)
                self.assertEqual(workflow.completion(key, self.scratch, "skipped")[1]["outcome"], "unresolved")

    def test_unavailable_and_malformed_results_notify_as_unresolved(self):
        for data in (None, b"", b"broken tool diagnostics\n", b'{"outcome":"inspection"}\n', b"{}\n\n"):
            with self.subTest(data=data), patch.dict(os.environ, self.env), patch.object(workflow, "notify") as send:
                if data is not None:
                    (self.scratch / "result.json").write_bytes(data)
                self.assertEqual(workflow.main("notify", "migrate", str(self.scratch)), 0)
                send.assert_called_once()
                self.assertIn("Unresolved.", send.call_args.args[0]["message"])

    def test_restoration_and_maintenance_use_runtime_notifications(self):
        restored = "b" * 40
        cases = (
            ("restore", workflow.PublicationResult(operation="operator_restoration", outcome="predecessor_restored",
                                                   recovery="verified", restored=restored, observed_head=restored,
                                                   public_head=restored, public_converged=True)),
            ("maintain", workflow.MaintenanceResult(outcome="verified_completion", mode="delete",
                                                   family="moonlight-qt", plan={}, deleted=[{"id": 71}],
                                                   owner_attention=False)),
        )
        for key, result in cases:
            with self.subTest(operation=key), patch.dict(os.environ, self.env), patch.object(workflow, "notify") as send:
                expected = self.result(key, result)["notification"]
                self.assertEqual(workflow.main("notify", key, str(self.scratch)), 0)
                send.assert_called_once_with(expected, url_title="View operation run")

    def test_restoration_summary_includes_accepted_status_and_cleanup_fields(self):
        expected_head, predecessor, restored, observed_head = (char * 40 for char in "abcd")
        self.result("restore", workflow.PublicationResult(
            operation="operator_restoration", outcome="restoration_unconfirmed", reason="restoration_unconfirmed",
            expected_head=expected_head, predecessor=predecessor, restored=restored, observed_head=observed_head,
            public_head=restored, public_converged=False, recovery="unconfirmed", cleanup="stopped",
            cleanup_removed=[73], cleanup_unverified=[74], owner_attention=True,
        ))
        env = self.env | {"OPERATION_STATUS": "failure", "OPERATION_EXIT": "1", "NOTIFICATION_STATUS": "success"}
        with patch.dict(os.environ, env), redirect_stdout(io.StringIO()):
            self.assertEqual(workflow.main("report", "restore", str(self.scratch)), 0)
        summary = (self.scratch / "summary").read_text()
        for label, value in {
            "Operation": "operator_restoration", "Outcome": "restoration_unconfirmed",
            "Publication verified": False, "Restoration verified": False, "Recovery": "unconfirmed",
            "Predecessor": predecessor, "Restored": restored, "Expected head": expected_head,
            "Observed head": observed_head, "Public head": restored, "Public converged": False,
            "Cleanup": "stopped", "Cleanup removed": [73], "Cleanup unverified": [74], "Owner attention": True,
        }.items():
            self.assertIn(f"- {label} — `{json.dumps(value)}`", summary)
        self.assertIn("- Process exit status — 1", summary)
        self.assertIn("- Pushover notification — delivered", summary)

    def test_process_result_disagreement_retains_runtime_evidence_only_in_log(self):
        data = b'{"destination":[377187874,{}],"sources":{}}'
        (self.scratch / workflow.INVENTORY_FILE).write_bytes(data)
        cases = (
            ("migrate", workflow.MigrationResult(outcome="inspection", mode="inspect", plan={},
                                                observed_inventory_sha256=hashlib.sha256(data).hexdigest()),
             "failure", "124"),
            ("maintain", workflow.MaintenanceResult(outcome="partial_maintenance"), "success", "0"),
        )
        for key, result, status, code in cases:
            with self.subTest(operation=key):
                original = self.result(key, result)
                env = self.env | {"OPERATION_STATUS": status, "OPERATION_EXIT": code}
                with (patch.dict(os.environ, env), patch.object(workflow, "notify") as send,
                      redirect_stdout(io.StringIO()) as log):
                    self.assertEqual(workflow.main("notify", key, str(self.scratch)), 0)
                    self.assertEqual(workflow.main("report", key, str(self.scratch)), 0)
                send.assert_called_once()
                self.assertIn("Unresolved.", send.call_args.args[0]["message"])
                self.assertFalse(Path(env["GITHUB_OUTPUT"]).exists())
                logged_result, = [row.removeprefix("result=")
                                  for row in log.getvalue().splitlines()
                                  if row.startswith("result=")]
                self.assertEqual(json.loads(logged_result), {
                    "outcome": "unresolved", "reason": "process_result_disagreement", "owner_attention": True,
                })
                logged, = [row.split("=", 1)[1] for row in log.getvalue().splitlines()
                           if row.startswith("runtime_result_disagreement=")]
                self.assertEqual(json.loads(logged), original)
                summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text()
                self.assertIn(f"Process exit status — {code}", summary)
                self.assertNotIn("Approval inventory evidence", summary)

    def test_malformed_evidence_is_excluded_from_disagreement_log(self):
        cases = (
            ("migrate", workflow.MigrationResult(outcome="inspection", mode="inspect", plan={}),
             {"reason": "Raw diagnostic\nshould not be logged"}),
            ("maintain", workflow.MaintenanceResult(outcome="verified_noop", mode="inspect", plan={}),
             {"notification": {"title": "Package pool maintenance", "message": "Diagnostics", "token": "private"}}),
            ("restore", workflow.PublicationResult(operation="operator_restoration", outcome="restoration_unconfirmed",
                                                   recovery="unconfirmed"),
             {"cleanup_unverified": ["opaque diagnostics"]}),
        )
        for key, value, invalid in cases:
            with self.subTest(operation=key):
                payload = self.result(key, value) | invalid
                (self.scratch / "result.json").write_text(json.dumps(payload) + "\n")
                status = "success" if key == "restore" else "failure"
                with (patch.dict(os.environ, self.env | {"OPERATION_STATUS": status}),
                      patch.object(workflow, "notify") as send, redirect_stdout(io.StringIO()) as log):
                    self.assertEqual(workflow.main("notify", key, str(self.scratch)), 0)
                    self.assertEqual(workflow.main("report", key, str(self.scratch)), 0)
                self.assertIn("Unresolved.", send.call_args.args[0]["message"])
                self.assertIn('"reason": "result_unavailable"', log.getvalue())
                self.assertNotIn("runtime_result_disagreement=", log.getvalue())
                self.assertNotIn("diagnostic", log.getvalue().lower())
                self.assertNotIn("private", log.getvalue())

    def test_notification_and_summary_errors_preserve_verified_evidence(self):
        value = workflow.MaintenanceResult(outcome="verified_noop", mode="inspect", owner_attention=False,
                                           plan={"protection_sources": {"current": "a" * 40}})
        self.result("maintain", value)
        (self.scratch / "plan.json").write_text(json.dumps(value.plan) + "\n")
        env = self.env | {"NOTIFICATION_STATUS": "failure"}
        with patch.dict(os.environ, env), patch.object(workflow, "notify", side_effect=OSError) as send:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(workflow.main("notify", "maintain", str(self.scratch)), 1)
                self.assertEqual(workflow.main("report", "maintain", str(self.scratch)), 0)
            send.assert_called_once()
        summary = (self.scratch / "summary").read_text()
        self.assertIn("verified_noop", summary)
        self.assertIn("Process exit status — 0", summary)
        self.assertIn("Pushover notification — failed", summary)
        env["GITHUB_STEP_SUMMARY"] = str(self.scratch / "missing" / "summary")
        env["GITHUB_OUTPUT"] = str(self.scratch / "missing" / "output")
        log = io.StringIO()
        with patch.dict(os.environ, env), redirect_stdout(log):
            self.assertEqual(workflow.main("report", "maintain", str(self.scratch)), 1)
        self.assertIn('"maintenance_verified": true', log.getvalue())
        self.assertIn('plan={"protection_sources"', log.getvalue())

    def test_migration_exposes_only_matching_approval_inventory(self):
        evidence = self.scratch / workflow.INVENTORY_FILE
        data = b'{"destination":[377187874,{}],"sources":{}}'
        result = workflow.MigrationResult(outcome="inspection", mode="inspect", plan={},
                                          observed_inventory_sha256=hashlib.sha256(data).hexdigest())
        self.result("migrate", result)
        for content in (b"", data):
            with self.subTest(content=content), patch.dict(os.environ, self.env), redirect_stdout(io.StringIO()) as log:
                evidence.write_bytes(content)
                self.assertEqual(workflow.main("report", "migrate", str(self.scratch)), 0)
            self.assertEqual("approval_inventory=" in log.getvalue(), content == data)
            output = Path(self.env["GITHUB_OUTPUT"])
            if content == data:
                self.assertEqual(output.read_text(), f"approval_inventory={evidence}\\n".replace("\\n", "\n"))
            else:
                self.assertFalse(output.exists())
            summary = Path(self.env["GITHUB_STEP_SUMMARY"]).read_text().splitlines()[-1]
            if content == data:
                self.assertIn("verified locally", summary)
                self.assertIn("Confirm successful publication in the subsequent artifact upload step.", summary)
            else:
                self.assertIn("Approval inventory evidence — unavailable", summary)

    def test_large_sanitized_result_remains_available_in_log(self):
        value = workflow.MaintenanceResult(outcome="blocked", plan={"unresolved": []})
        expected = self.result("maintain", value)
        env = self.env | {"OPERATION_STATUS": "failure", "OPERATION_EXIT": "1"}
        with patch.dict(os.environ, env), redirect_stdout(io.StringIO()) as log:
            self.assertEqual(workflow.main("report", "maintain", str(self.scratch)), 0)
        first_line = log.getvalue().splitlines()[0]
        self.assertEqual(json.loads(first_line.removeprefix("result=")), expected)
        self.assertFalse((self.scratch / "output").exists())

    def test_migration_supervisor_and_actual_exit_in_shell(self):
        action = steps(indent(ACTION.read_text(), "  "))
        script = dedent(action["Execute protected operation"].split("        run: |\n", 1)[1])
        self.assertIn("continue-on-error: true", action["Send Pushover operation result"])
        self.assertIn("continue-on-error: true", action["Record operation evidence and summary"])
        for key in OPERATIONS:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as directory:
                tools = Path(directory)
                for command, body in {"timeout": 'printf "%s\\n" "$@" > "$TIMEOUT_ARGS"\nexit 124',
                                      "python3": "exit 7"}.items():
                    path = tools / command
                    path.write_text(f"#!/bin/sh\n{body}\n")
                    path.chmod(0o700)
                args = tools / "args"
                output = tools / "output"
                env = {"PATH": directory, "OPERATION": key, "TMPDIR": str(self.scratch),
                       "GITHUB_OUTPUT": str(output), "TIMEOUT_ARGS": str(args)}
                actual = subprocess.run([shutil.which("bash"), "--noprofile", "--norc",
                                         "-e", "-o", "pipefail", "-c", script],
                                        env=env, text=True, capture_output=True)
                code = 124 if key == "migrate" else 7
                self.assertEqual(actual.returncode, code, actual.stderr)
                self.assertEqual(output.read_text(), f"exit_status={code}\n")
                if key == "migrate":
                    self.assertEqual(args.read_text().splitlines()[:4],
                                     ["--signal=INT", "--kill-after=30s", "110m", "python3"])
                else:
                    self.assertFalse(args.exists())


if __name__ == "__main__":
    unittest.main()
