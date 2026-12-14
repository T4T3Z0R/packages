import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from textwrap import dedent

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
SHARED = ROOT / ".github/actions/publish-package/action.yml"
PRODUCTION = "154947b58380af8e309cafd454484d2e8988966f"
SETUP_REPORT = "Report protected publisher setup failure"
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from package_release_contract import CONTRACTS
from publisher_candidate import COMMON_EVIDENCE, EXTRA_EVIDENCE, GENERATED_EVIDENCE


def production(workflow):
    return subprocess.check_output(
        ["git", "show", f"{PRODUCTION}:.github/workflows/{workflow}"], cwd=ROOT, text=True
    )


def job(source, name):
    return re.split(r"\n  [a-z-]+:\n", source.split(f"\n  {name}:\n", 1)[1], maxsplit=1)[0]


def steps(job_source):
    return dict(re.findall(r"^      - name: ([^\n]+)\n(.*?)(?=^      - name: |\Z)", job_source, re.M | re.S))


def run_step(step, directory, env):
    script = dedent(step.split("        run: |\n", 1)[1])
    script = (
        'export PATH="$FIXTURE_PATH"\n'
        'resolved_curl="$(command -v curl || :)"\n'
        '[[ -z "$resolved_curl" || "$resolved_curl" == "$FIXTURE_PATH/curl" ]] || exit 97\n'
        + script
    )
    return subprocess.run([shutil.which("bash"), "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
                          cwd=directory, env=env, capture_output=True, text=True)


def fixture_curl(directory):
    stub = directory / "curl"
    stub.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$@" >> "$CURL_CALLS"\nprintf "%s" "$HTTP_STATUS"\n'
        'exit "${CURL_EXIT_CODE:-0}"\n'
    )
    stub.chmod(0o700)
    return {
        "FIXTURE_PATH": str(directory), "CURL_CALLS": str(directory / "calls"), "HTTP_STATUS": "200",
        "PUSHOVER_APP_TOKEN": "fixture-token", "PUSHOVER_USER_KEY": "fixture-user",
        "GITHUB_REPOSITORY": "test/packages", "GITHUB_RUN_ID": "42",
        "GITHUB_STEP_SUMMARY": str(directory / "summary"),
    }


class WorkflowParityTests(unittest.TestCase):
    def test_protected_contract_and_dispatch_match_production(self):
        self.assertEqual({file.name for file in WORKFLOWS.glob("publish-*.yml")},
                         {contract.workflow for contract in CONTRACTS.values()})
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family):
                original = production(contract.workflow)
                current = (WORKFLOWS / contract.workflow).read_text()
                self.assertEqual(current.split("\npermissions:")[0], original.split("\npermissions:")[0])
                self.assertIn(f"    name: {contract.validation_job}\n", job(current, "validate"))
                approval = job(current, "approval-ready").replace(
                    "          CANDIDATE_ARTIFACT_ID: ${{ needs.validate.outputs.artifact_id }}\n", "")
                approval = re.sub(r"\n          if \[\[ ! \"\$CANDIDATE_ARTIFACT_ID\".*?\n          fi\n",
                                  "", approval, count=1, flags=re.S)
                self.assertEqual(approval.count("          curl --max-time 15 "), 1)
                approval = approval.replace("          curl --max-time 15 ", "          curl ", 1)
                self.assertEqual(approval, job(original, "approval-ready"))
                protected = job(current, "publish")
                self.assertEqual(protected.split("    if:")[0], job(original, "publish").split("    if:")[0])
                for declaration in (
                    "github.event_name == 'workflow_dispatch' &&",
                    "github.ref == 'refs/heads/main' &&",
                    "inputs.publish == true &&",
                    "needs.validate.outputs.artifact_id != ''",
                    "timeout-minutes: 120",
                    "environment:\n      name: arch-repo-publish",
                    "permissions:\n      actions: read\n      contents: write",
                    "concurrency:\n      group: arch-repo-publish\n      cancel-in-progress: false\n      queue: max",
                    "image: archlinux:latest",
                    "pacman -Syu --noconfirm --needed git gnupg python libarchive zstd",
                    "uses: actions/checkout@v6\n        with:\n          ref: ${{ github.sha }}\n          persist-credentials: false",
                    "uses: ./.github/actions/publish-package",
                    "workflow-inputs: ${{ toJSON(inputs) }}",
                    "selected-source: ${{ needs.validate.outputs.selected_source }}",
                    "artifact-id: ${{ needs.validate.outputs.artifact_id }}",
                ):
                    self.assertIn(declaration, protected)
                self.assertEqual(set(steps(protected)), {
                    "Install publishing dependencies", "Checkout package infrastructure",
                    "Run protected publisher", SETUP_REPORT,
                })
                self.assertNotIn("ARCH_REPO_SIGNING", current.split("\n  publish:\n")[0])
                self.assertEqual(protected.count("secrets.ARCH_REPO_SIGNING"), 2)

    def test_workflows_and_local_actions_cannot_invoke_retired_publication_paths(self):
        retired = (
            "assemble-repository.sh", "publish-repository.sh", "archive-repository.py",
            "publication-archive-gate.py", "publish-history.py", "plan-history-pruning.py",
            "plan-retention.py", "maintain-history.py",
        )
        for filename in retired:
            self.assertFalse((ROOT / "scripts/package-pipeline" / filename).exists(), filename)
        sources = list(WORKFLOWS.glob("*.yml")) + list((ROOT / ".github/actions").rglob("action.yml"))
        for path in sources:
            with self.subTest(path=path.relative_to(ROOT)):
                source = path.read_text()
                for filename in (*retired, "maintain-package-history.yml"):
                    self.assertNotIn(filename, source)

    def test_unsigned_build_and_inspection_match_production(self):
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family):
                original = steps(job(production(contract.workflow), "validate"))
                current = steps(job((WORKFLOWS / contract.workflow).read_text(), "validate"))
                differences = {name for name in original if original[name].rstrip() != current[name].rstrip()}
                upload = "Upload unsigned candidate and evidence"
                source = next(name for name in original if name.startswith("Load verified ")
                              or name == "Verify selected manifest source")
                original_upload = original[upload]
                if family == "noctalia-custom":
                    original_upload = original_upload.replace("        continue-on-error: true\n", "")
                self.assertEqual(current[upload].replace("        id: candidate\n", "").rstrip(),
                                 original_upload.rstrip())
                expected = {upload, source}
                if family == "gameshell":
                    inspection = "Inspect and smoke-test candidate"
                    self.assertEqual(current[inspection].replace("mkdir -p candidate\n",
                                     "mkdir -p candidate evidence/package-root\n"), original[inspection])
                    expected.add(inspection)
                if family.startswith("noctalia-"):
                    inspection = "Inspect candidate package"
                    self.assertEqual(current[inspection].replace("diagnostics/package-root", "evidence/package-root"),
                                     original[inspection])
                    expected.add(inspection)
                    self.assertEqual(current.keys() - original.keys(), {"Upload unsigned build diagnostics"})
                else:
                    self.assertEqual(current.keys(), original.keys())
                self.assertEqual(differences, expected)

    def test_candidate_layouts_and_noctalia_failure_evidence(self):
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family):
                source = (WORKFLOWS / contract.workflow).read_text()
                validation = job(source, "validate")
                current = steps(validation)
                candidate = current["Upload unsigned candidate and evidence"]
                self.assertIn(f"{family}-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}-candidate", candidate)
                self.assertIn("          path: |\n            candidate/\n            evidence/\n", candidate)
                self.assertIn("if-no-files-found: error", candidate)
                self.assertNotIn("continue-on-error", candidate)
                self.assertIn("artifact_id: ${{ steps.candidate.outputs.artifact-id }}", validation)
                evidence = set(re.findall(r"evidence/([a-zA-Z0-9.-]+)", validation))
                if contract.recipe_style == "fixed":
                    self.assertEqual(evidence, COMMON_EVIDENCE | {"package-names.txt"})
                    inspection = next(body for name, body in current.items() if name.startswith("Inspect "))
                    for member in contract.required + contract.optional:
                        self.assertIn(member, inspection)
                else:
                    self.assertEqual(evidence, COMMON_EVIDENCE | GENERATED_EVIDENCE | EXTRA_EVIDENCE[family])
                if family.startswith("noctalia-"):
                    self.assertIn("diagnostics/package-root", validation)
                    diagnostics = current["Upload unsigned build diagnostics"]
                    self.assertIn("if: always()", diagnostics)
                    self.assertIn("continue-on-error: true", diagnostics)
                    self.assertIn("            diagnostics/\n            evidence/\n", diagnostics)
                else:
                    self.assertNotIn("package-root", validation)
                if family == "noctalia-custom":
                    self.assertIn("if: always()", candidate)
                    self.assertIn("    if: inputs.publish == true\n", job(source, "approval-ready"))

    def test_missing_required_artifact_id_fails_approval_before_the_alert(self):
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                approval = job((WORKFLOWS / contract.workflow).read_text(), "approval-ready")
                step = steps(approval)["Send Pushover approval notification"]
                self.assertNotIn("needs.validate.outputs.artifact_id", approval.split("    steps:", 1)[0])
                self.assertIn("CANDIDATE_ARTIFACT_ID: ${{ needs.validate.outputs.artifact_id }}", step)
                self.assertNotIn("continue-on-error", step)
                env = fixture_curl(scratch) | {"SOURCE_REF": "latest", "SOURCE_TAG": "v1.2.3",
                                              "PKGVER": "1.2.3", "PKGREL": "1"}
                for artifact_id in ("", "candidate", "0", "123"):
                    with self.subTest(artifact_id=artifact_id):
                        result = run_step(step, scratch, env | {"CANDIDATE_ARTIFACT_ID": artifact_id})
                        if artifact_id != "123":
                            self.assertEqual(result.returncode, 1)
                            self.assertIn("Required unsigned candidate artifact ID", result.stdout)
                            self.assertFalse((scratch / "calls").exists())
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            args = (scratch / "calls").read_text().splitlines()
                            self.assertEqual(args[:2], ["--max-time", "15"])
                            self.assertIn("title=Package approval required", args)
                for curl_exit in (22, 28):
                    with self.subTest(curl_exit=curl_exit):
                        failed = run_step(step, scratch, env | {"CANDIDATE_ARTIFACT_ID": "123",
                                                               "CURL_EXIT_CODE": str(curl_exit)})
                        self.assertEqual(failed.returncode, curl_exit, failed.stderr)

    def test_setup_fallback_is_identical_and_only_runs_when_publisher_was_skipped(self):
        fallback = steps(job((WORKFLOWS / "publish-broot.yml").read_text(), "publish"))[SETUP_REPORT]
        for contract in CONTRACTS.values():
            with self.subTest(workflow=contract.workflow):
                protected = steps(job((WORKFLOWS / contract.workflow).read_text(), "publish"))
                self.assertIn("id: setup", protected["Install publishing dependencies"])
                self.assertIn("id: checkout", protected["Checkout package infrastructure"])
                self.assertIn("id: publisher", protected["Run protected publisher"])
                for name, step in protected.items():
                    if name != SETUP_REPORT:
                        self.assertNotIn("continue-on-error", step)
                self.assertEqual(protected[SETUP_REPORT], fallback)
        self.assertIn("failure() && !cancelled() && steps.publisher.outcome == 'skipped' &&\n"
                      "          (steps.setup.outcome == 'failure' || steps.checkout.outcome == 'failure')", fallback)
        self.assertIn("continue-on-error: true", fallback)
        self.assertIn("working-directory: /tmp", fallback)
        self.assertIn("steps.checkout.outcome == 'failure' && 'infrastructure checkout' || 'dependency installation'",
                      fallback)
        self.assertNotIn("ARCH_REPO_SIGNING", fallback)
        self.assertNotIn("pacman", fallback)

    def test_setup_fallback_reports_each_stage_without_a_checkout(self):
        step = steps(job((WORKFLOWS / "publish-broot.yml").read_text(), "publish"))[SETUP_REPORT]
        cases = (
            ("dependency installation", "200", None, 0, "accepted"),
            ("infrastructure checkout", "200", None, 0, "accepted"),
            ("infrastructure checkout", "500", None, 1, "failed"),
            ("dependency installation", "200", "credentials", 0, "unavailable"),
            ("dependency installation", "200", "curl", 0, "unavailable"),
        )
        for stage, http_status, missing, code, delivery in cases:
            with self.subTest(stage=stage, status=http_status, missing=missing), \
                    tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                env = fixture_curl(scratch) | {"FAILED_SETUP_STEP": stage, "HTTP_STATUS": http_status}
                if missing == "credentials":
                    env["PUSHOVER_APP_TOKEN"] = ""
                elif missing == "curl":
                    (scratch / "curl").unlink()
                result = run_step(step, scratch, env)
                self.assertEqual(result.returncode, code, result.stderr)
                summary = (scratch / "summary").read_text()
                self.assertIn(f"result is unavailable because {stage} failed", summary)
                self.assertIn(f"Pushover notification {delivery}", summary)
                self.assertNotIn("fixture-token", result.stdout + result.stderr + summary)
                if missing is None:
                    calls = (scratch / "calls").read_text()
                    self.assertEqual(calls.count("https://api.pushover.net/1/messages.json"), 1)
                    self.assertIn("url=https://github.com/test/packages/actions/runs/42", calls)
                else:
                    self.assertFalse((scratch / "calls").exists())

    def test_verified_source_steps_export_current_selection(self):
        manifest = json.loads((ROOT / "arch/packages/manifest.json").read_text())["packages"]
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family), tempfile.TemporaryDirectory() as directory:
                source = (WORKFLOWS / contract.workflow).read_text()
                validation = job(source, "validate")
                self.assertIn("selected_source: ${{ steps.source-selection.outputs.selected_source }}", validation)
                selection = next(body for body in steps(validation).values() if "id: source-selection" in body)
                selected = manifest[family]["source_ref"]
                scratch = Path(directory)
                output = scratch / "output"
                env = os.environ | {
                    "GITHUB_ENV": str(scratch / "env"), "GITHUB_OUTPUT": str(output),
                    "SOURCE_SHA": selected, "SOURCE_TAG": selected, "PYTHONDONTWRITEBYTECODE": "1",
                }
                run = dedent(selection.split("        run: |\n", 1)[1])
                if family == "noctalia-greeter-t4t3z0r":
                    self.assertIn("evidence/upstream-tag-verification.json", run)
                    # The upstream step writes this evidence in Actions. Use its fixture here.
                    evidence = scratch / "tag.json"
                    evidence.write_text(json.dumps({"tag": selected}))
                    run = run.replace("evidence/upstream-tag-verification.json", str(evidence))
                self.assertEqual(subprocess.run(["bash", "-c", run], env=env, cwd=ROOT,
                                                capture_output=True, text=True, check=True).returncode, 0)
                self.assertEqual(output.read_text(), f"selected_source={selected}\n")

    def test_gameshell_detection_dependencies_and_outputs(self):
        workflow = CONTRACTS["gameshell"].workflow
        current = (WORKFLOWS / workflow).read_text()
        self.assertEqual(job(current, "detect"), job(production(workflow), "detect"))
        validation = job(current, "validate")
        self.assertIn("needs: detect\n    if: needs.detect.outputs.update == 'true'", validation)
        self.assertIn("ref: ${{ needs.detect.outputs.source_sha }}", validation)
        protected = job(current, "publish")
        self.assertIn("      needs.detect.outputs.update == 'true' &&", protected)
        for field in ("source_sha", "pkgver", "pkgrel", "package_file"):
            self.assertIn(f"gameshell-{field.replace('_', '-')}: ${{{{ needs.detect.outputs.{field} }}}}", protected)

    def test_shared_action_keeps_signing_and_notification_step_local(self):
        action = SHARED.read_text()
        download, publish = action.split("    - name: Publish approved candidate\n")
        publish, completion = publish.split("    - name: Send Pushover publication result\n")
        for block in (download, completion, (WORKFLOWS / "test-package-pipeline.yml").read_text()):
            self.assertNotIn("ARCH_REPO_SIGNING", block)
        self.assertIn("ARCH_REPO_SIGNING_KEY: ${{ inputs.signing-key }}", publish)
        self.assertIn("ARCH_REPO_SIGNING_PASSPHRASE: ${{ inputs.signing-passphrase }}", publish)
        self.assertNotIn("continue-on-error", publish)
        self.assertEqual(completion.count("if: always()"), 2)
        self.assertEqual(completion.count("continue-on-error: true"), 2)
        self.assertIn("NOTIFICATION_STATUS: ${{ steps.notification.outcome }}", completion)
        self.assertNotIn("GITHUB_TOKEN:", completion)

    def test_gameshell_release_lookup_fails_closed(self):
        source = (
            ROOT / ".github/workflows/publish-gameshell.yml"
        ).read_text()

        start = '          package_exists=false\n'
        end = '          {\n            echo "source_ref=$SOURCE_REF"\n'

        self.assertEqual(source.count(start), 1)
        self.assertEqual(source.count(end), 1)

        body = start + source.split(start, 1)[1].split(end, 1)[0]

        script = (
            "set -euo pipefail\n"
            "package_file=gameshell-2.0-1-any.pkg.tar.zst\n"
            + body
            + '\nprintf "%s:%s\\n" "$package_exists" "$update"\n'
        )

        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "gh"
            stub.write_text(
                "#!/bin/sh\n"
                "case \"$TEST_GH_MODE\" in\n"
                "  found) echo gameshell-2.0-1-any.pkg.tar.zst;;\n"
                "  missing) echo unrelated-1.0-1-any.pkg.tar.zst;;\n"
                "  error) echo 'API unavailable' >&2; exit 17;;\n"
                "  *) exit 99;;\n"
                "esac\n"
            )
            stub.chmod(0o755)

            cases = (
                ("pull_request", "", "error", 0, "false:true\n"),
                ("workflow_dispatch", "false", "error", 0, "false:true\n"),
                ("workflow_dispatch", "true", "error", 17, ""),
                ("workflow_dispatch", "true", "found", 0, "true:false\n"),
                ("workflow_dispatch", "true", "missing", 0, "false:true\n"),
            )

            for event, intent, mode, status, output in cases:
                with self.subTest(event=event, intent=intent, mode=mode):
                    env = os.environ.copy()
                    env.update({
                        "PATH": directory + os.pathsep + env.get("PATH", ""),
                        "TEST_GH_MODE": mode,
                        "RELEASE_TAG": "arch-repo",
                        "GITHUB_REPOSITORY": "T4T3Z0R/packages",
                        "GITHUB_EVENT_NAME": event,
                        "REQUESTED_PUBLISH": intent,
                    })

                    result = subprocess.run(
                        ["bash", "-c", script],
                        env=env,
                        capture_output=True,
                        text=True,
                    )

                    self.assertEqual(
                        result.returncode, status, result.stderr
                    )
                    self.assertEqual(result.stdout, output)

    def test_only_approved_housekeeping_workflows_are_scheduled(self):
        workflows = ROOT / ".github/workflows"
        self.assertFalse((
            workflows / "check-noctalia-greeter.yml"
        ).exists())
        scheduled = sorted(
            p.name for p in workflows.glob("*.yml")
            if "\n  schedule:\n" in p.read_text()
        )
        self.assertEqual(scheduled, [
            "check-package-upstream.yml",
            "reconcile-package-candidates.yml",
        ])

        reconciliation = (
            workflows / "reconcile-package-candidates.yml"
        ).read_text()

        self.assertIn("workflow_run:", reconciliation)
        self.assertIn("types: [completed]", reconciliation)
        self.assertIn("workflow_dispatch:", reconciliation)
        self.assertIn("issues: write", reconciliation)
        self.assertIn(
            "close_published_candidates.py", reconciliation
        )
        self.assertIn(
            "group: package-candidate-issue-writes",
            reconciliation,
        )
        self.assertIn(
            "persist-credentials: false", reconciliation
        )

        for forbidden in (
            "contents: write",
            "actions: write",
            "pull-requests: write",
            "environment:",
            "gh workflow run",
            "gh release upload",
            "gh release delete-asset",
            "ARCH_REPO_SIGNING",
            "publish-repository.sh",
            "assemble-repository.sh",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, reconciliation)
        discovery = (
            workflows / "check-package-upstream.yml"
        ).read_text()
        self.assertIn("report_upstream.py", discovery)
        self.assertIn("write-reviews:", discovery)
        for path in workflows.glob("*.yml"):
            with self.subTest(workflow=path.name):
                self.assertNotIn("-f publish=true", path.read_text())


    def test_noctalia_source_ref_shell_safety(self):
        source = (
            ROOT / ".github/workflows/publish-noctalia-custom.yml"
        ).read_text()

        for name in ("Candidate summary",):
            with self.subTest(step=name):
                marker = f"      - name: {name}" + chr(10)
                self.assertEqual(source.count(marker), 1)

                block = source.split(marker, 1)[1].split(
                    chr(10) + "      - name:", 1
                )[0]

                self.assertIn(
                    "SOURCE_REF: ${{ inputs.source_ref }}", block
                )
                self.assertIn("        run: |", block)

                shell = block.split("        run: |", 1)[1]

                self.assertIn('echo "- Requested source:', shell)
                self.assertEqual(shell.count("${SOURCE_REF}"), 1)
                self.assertNotIn("${{ inputs.source_ref }}", shell)

if __name__ == "__main__":
    unittest.main()
