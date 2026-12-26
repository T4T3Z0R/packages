import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from textwrap import dedent
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
SHARED = ROOT / ".github/actions/publish-package/action.yml"
PRODUCTION = "154947b58380af8e309cafd454484d2e8988966f"
SETUP_REPORT = "Report protected publisher setup failure"


def reviewed_action(workflow, name):
    source = (WORKFLOWS / workflow).read_text()
    refs = set(re.findall(r"^\s*(?:- )?uses: (" + re.escape(name) + r"@[^\n]+)$", source, re.M))
    if len(refs) != 1 or not re.fullmatch(re.escape(name) + r"@[0-9a-f]{40}(?: # [^\n]+)?", next(iter(refs), "")):
        raise ValueError(f"Expected a single immutable reference to {name} in {workflow}")
    return refs.pop()


CHECKOUT_REF = reviewed_action("test-package-pipeline.yml", "actions/checkout")
UPLOAD_ARTIFACT_REF = reviewed_action("check-package-upstream.yml", "actions/upload-artifact")
DOWNLOAD_ARTIFACT_REF = reviewed_action("check-package-upstream.yml", "actions/download-artifact")
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from package_release_contract import CONTRACTS
from publisher_candidate import COMMON_EVIDENCE, EXTRA_EVIDENCE, GENERATED_EVIDENCE
from review_arch_image import current_image
import validate_noctalia_candidate as noctalia_validation
from validate_noctalia_candidate import reports_for
from validate_gameshell_candidate import REPORTS as GAMESHELL_REPORTS

ARCH_IMAGE = current_image(ROOT)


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


def run_validation_step(step, directory, env):
    script = dedent(step.split("        run: |\n", 1)[1])
    return subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
                          cwd=directory, env=os.environ | env, capture_output=True, text=True)


def git(directory, *args):
    return subprocess.check_output(
        ["git", "-C", str(directory), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
        text=True, stderr=subprocess.PIPE).strip()


def fixture_repo(directory):
    directory.mkdir(parents=True)
    git(directory, "init", "-q")
    git(directory, "commit", "--allow-empty", "-qm", "Security baseline")
    return git(directory, "rev-parse", "HEAD")


class WorkflowParityTests(unittest.TestCase):
    def test_retained_workflows_use_reviewed_action_and_container_refs(self):
        actions = ROOT / ".github/actions"
        sources = sorted(WORKFLOWS.glob("*.y*ml")) + sorted(actions.rglob("action.y*ml"))
        reviewed_actions = {CHECKOUT_REF, UPLOAD_ARTIFACT_REF, DOWNLOAD_ARTIFACT_REF}
        for path in sources:
            with self.subTest(path=path.relative_to(ROOT)):
                source = path.read_text()
                references = re.findall(r"^\s*(?:- )?uses: ([^\n]+)$", source, re.M)
                self.assertLessEqual({ref for ref in references if not ref.startswith("./")}, reviewed_actions)
                self.assertLessEqual(set(re.findall(r"^\s*image: ([^\n]+)$", source, re.M)), {ARCH_IMAGE})
                nonpersisted = re.findall(
                    r"^        uses: actions/checkout@[^\n]+\n        with:\n"
                    r"(?:          [^\n]*\n)*?          persist-credentials: false$",
                    source, re.M,
                )
                self.assertEqual(len(nonpersisted), references.count(CHECKOUT_REF))

    def test_protected_contract_and_dispatch_match_production(self):
        self.assertEqual({file.name for file in WORKFLOWS.glob("publish-*.yml")},
                         {contract.workflow for contract in CONTRACTS.values()})
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family):
                original = production(contract.workflow)
                current = (WORKFLOWS / contract.workflow).read_text()
                header = current.split("\npermissions:")[0]
                if family == "noctalia-custom":
                    header = header.replace("Exact manifest-approved Noctalia source commit", "Noctalia source branch, tag, or commit")
                    header = header.replace("        required: true\n", "        required: true\n        default: custom\n", 1)
                if family == "gameshell":
                    header = header.replace("recipe validation", "latest")
                    header = header.replace("Exact manifest-approved GameShell source commit", "Upstream GameShell release tag")
                    header = header.replace("        required: true\n", "        required: true\n        default: latest\n", 1)
                self.assertEqual(header, original.split("\npermissions:")[0])
                self.assertIn(f"    name: {contract.validation_job}\n", job(current, "validate"))
                self.assertIn("timeout-minutes: 120",
                              job(current, "validate"))
                alert = job(current, "approval-ready")
                self.assertIn("    if: >-\n      github.event_name == 'workflow_dispatch' &&\n"
                              "      github.ref == 'refs/heads/main' &&\n      inputs.publish == true\n", alert)
                approval = alert.replace(
                    "          CANDIDATE_ARTIFACT_ID: ${{ needs.validate.outputs.artifact_id }}\n", "")
                approval = re.sub(r"\n          if \[\[ ! \"\$CANDIDATE_ARTIFACT_ID\".*?\n          fi\n",
                                  "", approval, count=1, flags=re.S)
                self.assertEqual(approval.count("    permissions: {}\n"), 1)
                approval = approval.replace("    permissions: {}\n", "", 1)
                self.assertEqual(approval.count("          curl --max-time 15 "), 1)
                approval = approval.replace("          curl --max-time 15 ", "          curl ", 1)
                old_approval = job(original, "approval-ready")
                if family == "gameshell":
                    old_approval = old_approval.replace("      needs.detect.outputs.update == 'true' &&\n", "")
                self.assertEqual(re.sub(r"(?ms)^    if: .*?(?=^    runs-on:)", "", approval),
                                 re.sub(r"(?ms)^    if: .*?(?=^    runs-on:)", "", old_approval))
                protected = job(current, "publish")
                old_dependencies = job(original, "publish").split("    if:")[0]
                old_dependencies = old_dependencies.replace("[validate, approval-ready]", "validate")
                old_dependencies = old_dependencies.replace("      - approval-ready\n", "")
                self.assertEqual(protected.split("    if:")[0], old_dependencies)
                self.assertNotIn("approval-ready", protected)
                for declaration in (
                    "github.event_name == 'workflow_dispatch' &&",
                    "github.ref == 'refs/heads/main' &&",
                    "inputs.publish == true &&",
                    "needs.validate.outputs.artifact_id != ''",
                    "timeout-minutes: 120",
                    "environment:\n      name: arch-repo-publish",
                    "permissions:\n      actions: read\n      contents: write",
                    "concurrency:\n      group: arch-repo-publish\n      cancel-in-progress: false\n      queue: max",
                    f"image: {ARCH_IMAGE}",
                    "pacman -Syu --noconfirm --needed git gnupg python libarchive zstd",
                    f"uses: {CHECKOUT_REF}\n        with:\n"
                    "          ref: ${{ github.sha }}\n          persist-credentials: false",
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
        upload = "Upload unsigned candidate and evidence"
        diagnostics = "Upload unsigned build diagnostics"
        affected = {
            "wezterm": (
                set(), {"Verify upstream Git-derived package version"}, set(),
            ),
            "gameshell": (
                {"Checkout package infrastructure", "Checkout exact upstream source",
                 "Build unsigned package", "Generate package sources", "Candidate summary",
                 "Install validation dependencies"},
                {"Verify mutable upstream tag has not moved"}, {diagnostics},
            ),
            "noctalia-custom": (
                {"Checkout package infrastructure", "Checkout Noctalia source",
                 "Resolve source metadata", "Generate package source", "Candidate summary",
                 "Install validation dependencies", "Create build user",
                 "Preflight package metadata", "Check formatting"},
                set(), {diagnostics},
            ),
            "noctalia-greeter-t4t3z0r": (
                {"Checkout package infrastructure", "Checkout upstream greeter",
                 "Install validation dependencies", "Create package source",
                 "Build unsigned package"},
                {"Verify upstream tag and security baseline"}, {diagnostics},
            ),
        }
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family):
                original = steps(job(production(contract.workflow), "validate"))
                current = steps(job((WORKFLOWS / contract.workflow).read_text(), "validate"))
                for name, step in current.items():
                    step = step.replace(UPLOAD_ARTIFACT_REF, "actions/upload-artifact@v4")
                    step = step.replace(CHECKOUT_REF, "actions/checkout@v6")
                    if family == "wezterm" and name == "Checkout package infrastructure":
                        self.assertIn("          persist-credentials: false", step)
                    if (family not in affected or family == "wezterm") and original.get(name, "").rstrip() == "        uses: actions/checkout@v6":
                        step = step.replace("        with:\n          persist-credentials: false\n", "", 1)
                    current[name] = step
                if family == "engrampa":
                    transitions = (
                        (
                            "Verify pinned Engrampa recipe",
                            "          test -s arch/engrampa/engrampa-fix-window-size.patch",
                            "\n".join((
                                "          patch=arch/engrampa/engrampa-fix-window-size.patch",
                                "          if grep -Fxq '  engrampa-fix-window-size.patch' arch/engrampa/PKGBUILD; then",
                                '            test -s "$patch"',
                                '            test ! -L "$patch"',
                                "          else",
                                '            test ! -e "$patch"',
                                '            test ! -L "$patch"',
                                "          fi",
                            )),
                        ),
                        (
                            "Inspect candidate and record checksums",
                            "Pinned upstream BLAKE2b, local patch and package build",
                            "Pinned upstream BLAKE2b, required source inputs and package build",
                        ),
                    )

                    for name, old, new in transitions:
                        self.assertEqual(original[name].count(old), 1)
                        self.assertEqual(
                            current[name].rstrip(),
                            original[name].replace(old, new, 1).rstrip(),
                        )
                        current[name] = original[name]

                differences = {name for name in original.keys() & current.keys()
                               if original[name].rstrip() != current[name].rstrip()}
                source = next(name for name in original if name.startswith("Load verified ")
                              or name == "Verify selected manifest source")
                original_upload = original[upload]
                if family == "noctalia-custom":
                    original_upload = original_upload.replace("        continue-on-error: true\n", "")
                self.assertEqual(current[upload].replace("        id: candidate\n", "").rstrip(),
                                 original_upload.rstrip())
                changed, removed, added = affected.get(family, (set(), set(), set()))
                expected = {upload, source} | changed
                if family.startswith("noctalia-"):
                    inspection = "Inspect candidate package"
                    self.assertIn("validate_noctalia_candidate.py validate", current[inspection])
                    self.assertIn(family, current[inspection])
                    setup = "Create build user" if family == "noctalia-custom" else "Build unsigned package"
                    self.assertIn("validate_noctalia_candidate.py prepare", current[setup])
                    self.assertNotIn("ldd ", current[inspection])
                    self.assertNotIn("bsdtar -xf", current[inspection])
                    expected.add(inspection)
                elif family == "gameshell":
                    inspection = "Inspect and smoke-test candidate"
                    self.assertIn("validate_gameshell_candidate.py validate", current[inspection])
                    self.assertIn('build/gameshell "$EXPECTED_PACKAGE" "$SOURCE_SHA"', current[inspection])
                    self.assertNotIn("pacman -U", current[inspection])
                    self.assertIn("validate_noctalia_candidate.py prepare", current["Generate package sources"])
                    self.assertIn("validation-input/PKGBUILD", current["Build unsigned package"])
                    self.assertIn("docker docker-buildx", current["Install validation dependencies"])
                    expected.add(inspection)
                self.assertEqual(current.keys() - original.keys(), added | {"Require exact unsigned candidate artifact identity"})
                self.assertEqual(original.keys() - current.keys(), removed)
                self.assertEqual(differences, expected)

    def noctalia_preflight_evidence(self):
        # Exercise the real evidence writer without requiring native makepkg.
        srcinfo = b"pkgbase = noctalia-custom\n\tdepends = bash\n\tmakedepends = meson\n"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)

            def generate(user, *args, **kwargs):
                if args == ("makepkg", "--printsrcinfo"):
                    kwargs["stdout"].write(srcinfo)

            with (
                patch.object(noctalia_validation, "EVIDENCE", output),
                patch.object(noctalia_validation, "as_user", side_effect=generate) as as_user,
                patch.object(noctalia_validation, "run") as run,
            ):
                noctalia_validation.preflight(output)

            self.assertEqual((output / "rendered-SRCINFO").read_bytes(), srcinfo)
            self.assertEqual(as_user.call_count, 2)
            as_user.assert_any_call("builduser", "bash", "-n", output / "PKGBUILD")
            user, *args = as_user.call_args.args
            self.assertEqual((user, *args), ("builduser", "makepkg", "--printsrcinfo"))
            self.assertEqual(as_user.call_args.kwargs["cwd"], output)
            run.assert_called_once_with(["pacman", "-T", "--", "bash", "meson"])
            return {item.name for item in output.iterdir()}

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
                    if family.startswith("noctalia-"):
                        evidence |= reports_for(family) | {"package-SHA256SUMS"}
                    elif family == "gameshell":
                        evidence |= GAMESHELL_REPORTS | {"package-SHA256SUMS"}
                    if family == "noctalia-custom":
                        self.assertIn("validate_noctalia_candidate.py preflight",
                                      current["Preflight package metadata"])
                        evidence.update(self.noctalia_preflight_evidence())
                    self.assertEqual(evidence, COMMON_EVIDENCE | GENERATED_EVIDENCE | EXTRA_EVIDENCE[family])
                if family.startswith("noctalia-"):
                    self.assertNotIn("diagnostics/package-root", validation)
                    self.assertIn("validate_noctalia_candidate.py validate", validation)
                    diagnostics = current["Upload unsigned build diagnostics"]
                    self.assertIn("if: always()", diagnostics)
                    self.assertIn("continue-on-error: true", diagnostics)
                    self.assertIn("            diagnostics/\n            evidence/\n", diagnostics)
                else:
                    self.assertNotIn("package-root", validation)
                    if family == "gameshell":
                        self.assertIn("            diagnostics/\n            evidence/\n",
                                      current["Upload unsigned build diagnostics"])
                if family == "noctalia-custom":
                    self.assertIn("if: always()", candidate)

    def test_missing_required_artifact_id_fails_approval_before_the_alert(self):
        for family, contract in CONTRACTS.items():
            with self.subTest(family=family), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                approval = job((WORKFLOWS / contract.workflow).read_text(), "approval-ready")
                step = steps(approval)["Send Pushover approval notification"]
                self.assertNotIn("needs.validate.outputs.artifact_id", approval.split("    steps:", 1)[0])
                self.assertIn("CANDIDATE_ARTIFACT_ID: ${{ needs.validate.outputs.artifact_id }}", step)
                validation = steps(job((WORKFLOWS / contract.workflow).read_text(), "validate"))
                gate = validation["Require exact unsigned candidate artifact identity"]
                self.assertIn("CANDIDATE_ARTIFACT_ID: ${{ steps.candidate.outputs.artifact-id }}", gate)
                self.assertNotIn("continue-on-error", gate)
                self.assertNotIn("if:", gate.split("        run:")[0])
                self.assertLess(list(validation).index("Upload unsigned candidate and evidence"),
                                list(validation).index("Require exact unsigned candidate artifact identity"))
                for identity in ("", "0", "malformed", "1" * 21, "123"):
                    checked = run_step(gate, scratch, fixture_curl(scratch) | {"CANDIDATE_ARTIFACT_ID": identity})
                    self.assertEqual(checked.returncode, 0 if identity == "123" else 1)
                    self.assertFalse((scratch / "calls").exists())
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
                for missing in ("PUSHOVER_APP_TOKEN", "PUSHOVER_USER_KEY"):
                    (scratch / "calls").unlink(missing_ok=True)
                    failed = run_step(step, scratch, env | {"CANDIDATE_ARTIFACT_ID": "123", missing: ""})
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertFalse((scratch / "calls").exists())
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
            if family in EXTRA_EVIDENCE:
                continue  # Generated recipes use checked-out source fixtures below.
            with self.subTest(family=family), tempfile.TemporaryDirectory() as directory:
                source = (WORKFLOWS / contract.workflow).read_text()
                validation = job(source, "validate")
                self.assertIn("selected_source: ${{ steps.source-selection.outputs.selected_source }}", validation)
                selection = next(body for body in steps(validation).values() if "id: source-selection" in body)
                selected = manifest[family]["source_ref"]
                scratch = Path(directory)
                output = scratch / "output"
                env = {"GITHUB_ENV": str(scratch / "env"), "GITHUB_OUTPUT": str(output),
                       "PYTHONDONTWRITEBYTECODE": "1"}
                result = run_validation_step(selection, ROOT, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output.read_text(), f"selected_source={selected}\n")

    def test_gameshell_detection_dependencies_and_outputs(self):
        workflow = CONTRACTS["gameshell"].workflow
        current = (WORKFLOWS / workflow).read_text()
        detect = job(current, "detect")
        validation = job(current, "validate")
        self.assertIn("needs: detect", validation)
        self.assertIn("ref: ${{ needs.detect.outputs.source_sha }}", validation)
        self.assertIn("ref: ${{ env.SOURCE_SHA }}", detect)
        for checkout_job in (detect, validation):
            for step in steps(checkout_job).values():
                if "uses: actions/checkout@" in step:
                    self.assertIn("persist-credentials: false", step)
        protected = job(current, "publish")
        self.assertNotIn("outputs.update", current)
        self.assertNotIn("gh release view", current)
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
        self.assertIn("timeout --signal=INT --kill-after=30s 105m", publish)
        self.assertEqual(completion.count("if: always()"), 2)
        self.assertEqual(completion.count("continue-on-error: true"), 2)
        self.assertIn("NOTIFICATION_STATUS: ${{ steps.notification.outcome }}", completion)
        self.assertNotIn("GITHUB_TOKEN:", completion)

    def validation_checkout(self, scratch, family, **config):
        shutil.copytree(ROOT / "scripts/package-pipeline", scratch / "scripts/package-pipeline")
        manifest = json.loads((ROOT / "arch/packages/manifest.json").read_text())
        manifest["packages"][family].update(config)
        dest = scratch / "arch/packages/manifest.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(manifest))
        recipe = ROOT / "arch" / family
        shutil.copytree(recipe, scratch / "arch" / family, dirs_exist_ok=True)
        return {"GITHUB_WORKSPACE": str(scratch), "GITHUB_ENV": str(scratch / "env"),
                "GITHUB_OUTPUT": str(scratch / "output"), "PYTHONDONTWRITEBYTECODE": "1"}

    def test_gameshell_uses_approved_commit_even_when_latest_moves_or_disappears(self):
        workflow = (WORKFLOWS / "publish-gameshell.yml").read_text()
        detect = steps(job(workflow, "detect"))
        verify = steps(job(workflow, "validate"))["Verify selected manifest source"]
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            upstream = scratch / "source/GameShell"
            base = fixture_repo(upstream)
            git(upstream, "commit", "--allow-empty", "-qm", "Approved source")
            approved = git(upstream, "rev-parse", "HEAD")
            git(upstream, "commit", "--allow-empty", "-qm", "Different source")
            newer = git(upstream, "rev-parse", "HEAD")
            env = self.validation_checkout(scratch, "gameshell", source_ref=approved,
                                           version_base_commit=base, version_base="0.6.0")
            for event, requested in (("pull_request", ""), ("workflow_dispatch", approved)):
                (scratch / "env").write_text("")
                result = run_validation_step(detect["Resolve approved source"], scratch,
                    env | {"GITHUB_EVENT_NAME": event, "REQUESTED_SOURCE": requested})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"SOURCE_SHA={approved}\n", (scratch / "env").read_text())
            metadata = dict(line.split("=", 1) for line in (scratch / "env").read_text().splitlines())
            env.update(metadata)
            git(upstream, "tag", "latest", newer)
            git(upstream, "checkout", "--detach", approved)
            for state in ("moved", "absent"):
                with self.subTest(state=state):
                    result = run_validation_step(detect["Resolve package version"], scratch, env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"pkgver=0.6.0.r1.g{approved[:12]}\n", (scratch / "output").read_text())
                    result = run_validation_step(verify, scratch, env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if state == "moved":
                        git(upstream, "tag", "-d", "latest")
            git(upstream, "checkout", "--detach", newer)
            self.assertNotEqual(run_validation_step(verify, scratch, env).returncode, 0)

    def test_noctalia_versions_from_immutable_inputs_and_unsafe_values_refused(self):
        workflow = (WORKFLOWS / "publish-noctalia-custom.yml").read_text()
        validation = steps(job(workflow, "validate"))
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            upstream = scratch / "source/noctalia"
            wrong_base = fixture_repo(upstream)
            (upstream / "VERSION").write_text("5.6.0\n")
            git(upstream, "add", "VERSION")
            git(upstream, "commit", "-qm", "Upstream Noctalia 5.6.0")
            base = git(upstream, "rev-parse", "HEAD")
            git(upstream, "commit", "--allow-empty", "-qm", "Approved Noctalia")
            source = git(upstream, "rev-parse", "HEAD")
            env = self.validation_checkout(scratch, "noctalia-custom", source_ref=source,
                                           version_base_commit=base, version_base="5.6.0",
                                           version_sequence=100_000_000)
            env["REQUESTED_SOURCE"] = source
            for tag in (None, "v999.1.1", "v991.2.3"):
                if tag:
                    git(upstream, "tag", tag)
                (scratch / "env").write_text("")
                result = run_validation_step(validation["Resolve source metadata"], scratch, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                metadata = dict(line.split("=", 1) for line in (scratch / "env").read_text().splitlines())
                self.assertEqual(metadata["PKGVER"], f"5.6.0.custom.100000000.g{source[:8]}")
                result = run_validation_step(validation["Verify selected manifest source"], scratch, env | metadata)
                self.assertEqual(result.returncode, 0, result.stderr)
                bad = run_validation_step(validation["Verify selected manifest source"], scratch,
                                          env | metadata | {"BASE_SHA": wrong_base})
                self.assertNotEqual(bad.returncode, 0)
            manifest_path = scratch / "arch/packages/manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["packages"]["noctalia-custom"]["version_base"] = "5.6.0\nPKGVER=unsafe"
            manifest_path.write_text(json.dumps(manifest))
            (scratch / "env").write_text("")
            result = run_validation_step(validation["Resolve source metadata"], scratch, env)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((scratch / "env").read_text(), "")

    def test_gameshell_generator_privilege_handoff_and_installed_launcher(self):
        workflow = (WORKFLOWS / "publish-gameshell.yml").read_text()
        generate = steps(job(workflow, "validate"))["Generate package sources"]
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            upstream = scratch / "source/GameShell"
            fixture_repo(upstream)
            (upstream / "LICENSE").write_text("upstream license\n")
            (upstream / "utils").mkdir()
            generator = upstream / "utils/gameshell_archive.sh"
            generator.write_text(
                '#!/bin/bash\nset -eu\n'
                'test "$FIXTURE_USER" = builduser\n'
                'test -f "$GITHUB_WORKSPACE/build-user-created"\n'
                'test -f "$GITHUB_WORKSPACE/build-guard-checked"\n'
                'test "$1" = -N\n'
                'printf \'#!/bin/bash\\nprintf "starter %%s\\\\n" "$1"\\n\' > "$2.sh"\n'
            )
            generator.chmod(0o755)
            git(upstream, "add", "LICENSE", "utils")
            git(upstream, "commit", "-qm", "Archive generator fixture")
            source = git(upstream, "rev-parse", "HEAD")
            env = self.validation_checkout(scratch, "gameshell") | {"SOURCE_SHA": source, "PKGVER": "0.6.0"}
            bin_dir = scratch / "bin"
            bin_dir.mkdir()
            commands = {
                "python3": 'if [ "$*" = "-I scripts/package-pipeline/validate_noctalia_candidate.py prepare" ]; then\n'
                           '  touch "$GITHUB_WORKSPACE/build-user-created"\n'
                           '  touch "$GITHUB_WORKSPACE/build-guard-checked"\n'
                           'else\n'
                           f'  exec "{sys.executable}" "$@"\n'
                           'fi\n',
                "chown": 'test "$*" = "-R builduser:builduser source/GameShell"\n',
                "install": 'test "$*" = "-d -m700 -o builduser -g builduser build/gameshell-archive"\n'
                           'mkdir -p build/gameshell-archive\n',
                "runuser": 'test "$1 $2 $3" = "-u builduser --"\n'
                           'shift 3\nexport FIXTURE_USER=builduser\nexec "$@"\n',
            }
            for name, body in commands.items():
                tool = bin_dir / name
                tool.write_text("#!/bin/sh\nset -eu\n" + body)
                tool.chmod(0o755)
            env["PATH"] = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
            refused = run_validation_step(generate, scratch, env | {"PKGVER": "0.6.0; invalid"})
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse((scratch / "build").exists())
            result = run_validation_step(generate, scratch, env)
            self.assertEqual(result.returncode, 0, result.stderr)

            build = scratch / "build/gameshell"
            with tarfile.open(build / "GameShell-source.tar.gz") as archive:
                self.assertEqual(archive.extractfile("GameShell-source/LICENSE").read(), b"upstream license\n")
            dest = scratch / "package"
            subprocess.run(["bash", "-ec", 'source PKGBUILD; package'], cwd=build,
                           env=os.environ | {"pkgdir": str(dest)}, check=True)
            launcher = dest / "usr/bin/gameshell"
            starter = dest / "usr/share/gameshell/gameshell.sh"
            embedded_source = dest / f"usr/share/gameshell/source/GameShell-{source}.tar.gz"
            self.assertEqual(embedded_source.read_bytes(), (build / "GameShell-source.tar.gz").read_bytes())
            self.assertEqual((dest / "usr/share/licenses/gameshell/LICENSE").read_bytes(), b"upstream license\n")
            self.assertEqual(launcher.read_bytes(), (ROOT / "arch/gameshell/gameshell-launcher").read_bytes())
            self.assertTrue(os.access(launcher, os.X_OK))
            # Redirect the packaged starter path for the local behavior test.
            launcher.write_text(launcher.read_text().replace("/usr/share/gameshell/gameshell.sh", str(starter)))
            data_home = scratch / "xdg"
            launch_env = os.environ | {"HOME": str(scratch), "XDG_DATA_HOME": str(data_home)}
            launch_env.pop("GAMESHELL_HOME", None)
            for flag in ("-V", "-h"):
                self.assertEqual(subprocess.check_output([launcher, flag], env=launch_env, text=True),
                                 f"starter {flag}\n")
            state = data_home / "gameshell"
            self.assertEqual((state / "gameshell.sh").read_bytes(), starter.read_bytes())
            save = state / "gameshell-save-progress.sh"
            save.write_text("#!/bin/sh\necho saved progress\n")
            save.chmod(0o700)
            self.assertEqual(subprocess.check_output([launcher, "-V"], env=launch_env, text=True),
                             "saved progress\n")

    def test_greeter_source_binding_keeps_signature_and_ancestry_gates(self):
        workflow = (WORKFLOWS / "publish-noctalia-greeter.yml").read_text()
        verify = steps(job(workflow, "validate"))["Verify selected manifest source"]
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            upstream = scratch / "source/noctalia-greeter"
            baseline = fixture_repo(upstream)
            git(upstream, "commit", "--allow-empty", "-qm", "Approved Greeter")
            source = git(upstream, "rev-parse", "HEAD")
            git(upstream, "tag", "-am", "Original tag", "v1.7.1")
            tag_object = git(upstream, "rev-parse", "refs/tags/v1.7.1")
            git(upstream, "commit", "--allow-empty", "-qm", "Later unrelated required fix")
            missing_ancestor = git(upstream, "rev-parse", "HEAD")
            git(upstream, "checkout", "--detach", source)

            env = self.validation_checkout(scratch, "noctalia-greeter-t4t3z0r", source_ref="v1.7.1",
                                           source_commit=source, source_tag_object=tag_object)
            bin_dir = scratch / "bin"
            bin_dir.mkdir()
            curl = bin_dir / "curl"
            curl.write_text('#!/bin/sh\nprintf "%s\\n" "$TAG_JSON"\n')
            curl.chmod(0o755)
            tag = {"sha": tag_object, "tag": "v1.7.1", "object": {"type": "commit", "sha": source},
                   "verification": {"verified": True, "reason": "valid"}}
            env.update(PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", GH_TOKEN="fixture",
                       UPSTREAM_REPOSITORY="noctalia-dev/noctalia-greeter", REQUESTED_TAG="v1.7.1")
            for signature, ancestor, expected in ((True, baseline, 0), (False, baseline, 1),
                                                   (True, missing_ancestor, 1)):
                with self.subTest(signature=signature, ancestor=ancestor):
                    tag["verification"]["verified"] = signature
                    result = run_validation_step(verify, scratch,
                        env | {"TAG_JSON": json.dumps(tag), "SECURITY_FIX": ancestor})
                    self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual((scratch / "output").read_text(), "selected_source=v1.7.1\n")
            git(upstream, "tag", "-fam", "Replacement tag", "v1.7.1")
            result = run_validation_step(verify, scratch,
                env | {"TAG_JSON": json.dumps(tag), "SECURITY_FIX": baseline})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("differs from manifest", result.stderr)

    def test_reconciliation_runs_hourly_at_minute_47(self):
        reconciliation = (
            WORKFLOWS / "reconcile-package-candidates.yml"
        ).read_text()

        self.assertEqual(
            re.findall(r"(?m)^    - cron: '([^']+)'$", reconciliation),
            ["47 * * * *"],
        )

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
            "notify-package-intervention.yml",
            "notify-source-selection.yml",
            "reconcile-package-candidates.yml",
            "review-arch-image.yml",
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


    def test_noctalia_source_validation_contract(self):
        workflow = (WORKFLOWS / "publish-noctalia-custom.yml").read_text()
        validation = steps(job(workflow, "validate"))
        install = validation["Install validation dependencies"]
        for tool in ("clang-format", "clang-tidy"):
            self.assertIn(tool + " --version | grep -E 'version 23[.]'", install)
        self.assertIn("pacman -Q", install)
        fmt = validation["Check formatting"]
        self.assertIn("find src lib tests -type f", fmt)
        self.assertIn("clang-format --dry-run -Werror", fmt)
        self.assertIn("su builduser -c", fmt)
        self.assertIn("set -euo pipefail", fmt)
        self.assertIn("makepkg --noconfirm --clean --cleanbuild", validation["Build Pacman package"])
        self.assertIn("validate_noctalia_candidate.py validate", validation["Inspect candidate package"])
        for command in ("just build", "just test debug --print-errorlogs", "just lint"):
            self.assertIn(command, validation["Build, test, and lint source"])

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
