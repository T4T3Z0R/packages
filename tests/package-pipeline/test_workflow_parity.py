import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
class WorkflowParityTests(unittest.TestCase):
    def test_all_publishers_use_bounded_direct_transport(self):
        from test_workflow_credentials import load_workflow
        from test_composite_callers import FAMILIES, verify_callers
        from test_composite_transport_policy import (
            load_action, verify_structure,
        )

        workflows = ROOT / ".github/workflows"

        self.assertEqual(
            {path.name for path in workflows.glob("publish-*.yml")},
            set(FAMILIES),
        )

        for name in ("upload-candidate", "receive-candidate"):
            verify_structure(name, load_action(name))

        for name in FAMILIES:
            with self.subTest(workflow=name):
                source = (workflows / name).read_text()
                verify_callers(name, load_workflow(source))
                self.assertNotIn(
                    "name: Download exact validated candidate",
                    source,
                )

    def test_publishing_dependencies(self):
        names = (
            "publish-gameshell.yml",
            "publish-noctalia-custom.yml",
            "publish-noctalia-greeter.yml",
            "publish-wezterm.yml",
            "publish-ghostty.yml",
            "publish-keepassxc.yml",
            "publish-moonlight-qt.yml",
            "publish-yazi.yml",
            "publish-broot.yml",
            "publish-thunar.yml",
            "publish-mousepad.yml",
            "publish-engrampa.yml",
            "publish-syncthing.yml",
        )

        for name in names:
            with self.subTest(workflow=name):
                source = (
                    ROOT / ".github/workflows" / name
                ).read_text()

                block = source.split(
                    "      - name: Install publishing dependencies", 1
                )[1].split("\n      - name:", 1)[0]

                self.assertIn("diffutils", block)

    def test_ghostty_shared_pipeline(self):
        source = (
            ROOT / ".github/workflows/publish-ghostty.yml"
        ).read_text()

        required = (
            "PACKAGE_NAME: ghostty",
            "name: Verify pinned recipe and compiler",
            "name: Build split packages as unprivileged user",
            "ghostty-shell-integration",
            "ghostty-terminfo",
            "ghostty-nautilus",
            "name: Receive verified package candidate",
            "name: Verify validated candidate",
            "name: Sign and assemble approved repository",
            "name: Send Pushover approval notification",
            "name: arch-repo-publish",
            "ADDITIONAL_PACKAGE_FILES",
            "scripts/package-pipeline/sign-approved-repository.sh",
            "scripts/package-pipeline/publish-verified-repository.sh",
        )
        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        self.assertNotIn("gh release upload", source)
        self.assertNotIn("gh release delete-asset", source)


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

    def test_gameshell_shared_pipeline(self):
        source = (
            ROOT / ".github/workflows/publish-gameshell.yml"
        ).read_text()

        required = (
            "name: Resolve upstream candidate",
            "name: Validate unsigned candidate",
            "name: Receive verified package candidate",
            "name: Verify validated candidate",
            "name: Sign and assemble approved repository",
            "name: Send Pushover approval notification",
            "name: arch-repo-publish",
            "PACKAGE_NAME: gameshell",
            "scripts/package-pipeline/sign-approved-repository.sh",
            "scripts/package-pipeline/publish-verified-repository.sh",
            "github.event_name == 'workflow_dispatch'",
        )

        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)

        self.assertNotIn("gh release upload", source)
        self.assertNotIn("gh release delete-asset", source)

    def test_custom_shared_pipeline(self):
        source = (
            ROOT / ".github/workflows/publish-noctalia-custom.yml"
        ).read_text()

        required = (
            "name: Receive verified package candidate",
            "name: Verify validated candidate",
            "name: Sign and assemble approved repository",
            "name: Send Pushover approval notification",
            "name: arch-repo-publish",
            "ARCH_REPO_SIGNING_PASSPHRASE",
            "PACKAGE_NAME: noctalia-custom",
            "scripts/package-pipeline/sign-approved-repository.sh",
            "scripts/package-pipeline/publish-verified-repository.sh",
        )

        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)

        self.assertNotIn("gh release upload", source)
        self.assertNotIn("gh release delete-asset", source)

    def test_greeter_shared_pipeline(self):
        source = (
            ROOT / ".github/workflows/publish-noctalia-greeter.yml"
        ).read_text()

        required = (
            "name: Receive verified package candidate",
            "name: Verify validated candidate",
            "name: Sign and assemble approved repository",
            "name: Send Pushover approval notification",
            "name: arch-repo-publish",
            "ARCH_REPO_SIGNING_PASSPHRASE",
            "PACKAGE_NAME: noctalia-greeter-t4t3z0r",
            "scripts/package-pipeline/sign-approved-repository.sh",
            "scripts/package-pipeline/publish-verified-repository.sh",
        )

        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)

        self.assertNotIn("gh release upload", source)
        self.assertNotIn("gh release delete-asset", source)
        self.assertNotIn("default: v1.2.1", source)


    def test_moonlight_shared_pipeline(self):
        source = (
            ROOT / ".github/workflows/publish-moonlight-qt.yml"
        ).read_text()

        helper_path = "scripts/package-pipeline/build/makepkg-cleanbuild.sh"
        self.assertIn(helper_path, source)
        helper_source = (ROOT / helper_path).read_text()
        self.assertIn("makepkg --noconfirm --cleanbuild", helper_source)
        for forbidden_flag in (
            "--nocheck", "--skipinteg", "--skippgpcheck",
        ):
            self.assertNotIn(forbidden_flag, helper_source)

        required = (
            "PACKAGE_NAME: moonlight-qt",
            "name: Build and validate unsigned Moonlight Qt",
            helper_path,
            "moonlight-qt-debug",
            "name: Receive verified package candidate",
            "name: Verify validated candidate",
            "name: Sign and assemble approved repository",
            "name: Send Pushover approval notification",
            "name: arch-repo-publish",
            "name: Refuse existing version collisions",
            "scripts/package-pipeline/sign-approved-repository.sh",
            "scripts/package-pipeline/publish-verified-repository.sh",
        )

        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)

        for forbidden in (
            "--nocheck", "--skipinteg", "--skippgpcheck",
            "gh release upload", "gh release delete-asset",
        ):
            self.assertNotIn(forbidden, source)

    def test_keepassxc_shared_pipeline(self):
        source = (
            ROOT / ".github/workflows/publish-keepassxc.yml"
        ).read_text()

        helper_path = "scripts/package-pipeline/build/makepkg-signed-source.sh"
        self.assertIn(helper_path, source)
        helper_source = (ROOT / helper_path).read_text()
        self.assertIn("makepkg --noconfirm --cleanbuild", helper_source)
        for forbidden_flag in (
            "--nocheck", "--skipinteg", "--skippgpcheck",
        ):
            self.assertNotIn(forbidden_flag, helper_source)

        self.assertIn(
            "gpg --batch --import keys/pgp/*.asc",
            helper_source,
        )

        required = (
            "PACKAGE_NAME: keepassxc",
            "name: Build and validate unsigned KeePassXC",
            helper_path,
            "name: Receive verified package candidate",
            "name: Verify validated candidate",
            "name: Sign and assemble approved repository",
            "name: Send Pushover approval notification",
            "name: arch-repo-publish",
            "name: Refuse existing version collisions",
            "scripts/package-pipeline/sign-approved-repository.sh",
            "scripts/package-pipeline/publish-verified-repository.sh",
        )
        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)

        self.assertNotIn("makepkg --noconfirm --cleanbuild --nocheck", source)
        self.assertNotIn("gh release upload", source)
        self.assertNotIn("gh release delete-asset", source)



    def test_syncthing_shared_pipeline(self):
        source = (
            ROOT / ".github/workflows/publish-syncthing.yml"
        ).read_text()

        helper_path = "scripts/package-pipeline/build/makepkg-signed-source.sh"
        self.assertIn(helper_path, source)
        helper_source = (ROOT / helper_path).read_text()
        self.assertIn("makepkg --noconfirm --cleanbuild", helper_source)
        for forbidden_flag in (
            "--nocheck", "--skipinteg", "--skippgpcheck",
        ):
            self.assertNotIn(forbidden_flag, helper_source)

        self.assertIn(
            "gpg --batch --import keys/pgp/*.asc",
            helper_source,
        )

        required = (
            "PACKAGE_NAME: syncthing",
            "syncthing-discosrv",
            "syncthing-relaysrv",
            helper_path,
            "name: Receive verified package candidate",
            "name: Verify validated candidate",
            "name: Sign and assemble approved repository",
            "name: Send Pushover approval notification",
            "name: arch-repo-publish",
            "name: Refuse existing version collisions",
            "ADDITIONAL_PACKAGE_FILES",
            "scripts/package-pipeline/sign-approved-repository.sh",
            "scripts/package-pipeline/publish-verified-repository.sh",
        )

        for value in required:
            with self.subTest(marker=value):
                self.assertIn(value, source)

        self.assertNotIn("--nocheck", source)
        self.assertNotIn("gh release upload", source)
        self.assertNotIn("gh release delete-asset", source)




    def test_validation_only_legacy_publishers(self):
        names = (
            "noctalia-custom",
            "noctalia-greeter",
            "gameshell",
        )

        for name in names:
            with self.subTest(package=name):
                source = (
                    ROOT / ".github/workflows"
                    / f"publish-{name}.yml"
                ).read_text()

                dispatch = source.split("permissions:", 1)[0]
                self.assertIn("      publish:", dispatch)
                self.assertIn("        type: boolean", dispatch)
                self.assertIn("        default: false", dispatch)

                lines = source.splitlines()
                approval_start = lines.index("  approval-ready:")
                publish_start = lines.index("  publish:")

                approval = lines[approval_start:publish_start]
                publishing = lines[publish_start:]

                if name == "gameshell":
                    for job in (approval, publishing):
                        self.assertTrue(any(
                            "inputs.publish == true" in line
                            for line in job
                        ))
                        self.assertTrue(any(
                            "github.event_name == 'workflow_dispatch'" in line
                            for line in job
                        ))
                        self.assertFalse(any(
                            "github.event_name == 'schedule'" in line
                            for line in job
                        ))
                else:
                    self.assertIn(
                        "    if: ${{ github.repository == 'T4T3Z0R/packages' && github.ref == 'refs/heads/main' && (inputs.publish == true) }}",
                        approval,
                    )
                    self.assertIn(
                        "    if: ${{ github.repository == 'T4T3Z0R/packages' && github.ref == 'refs/heads/main' && (inputs.publish == true) }}",
                        publishing,
                    )

                    self.assertTrue(any(
                        "name: arch-repo-publish" in line
                        for line in publishing
                    ))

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
            "sign-approved-repository.sh",
            "publish-verified-repository.sh",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, reconciliation)
        discovery = (
            workflows / "check-package-upstream.yml"
        ).read_text()
        self.assertIn("report_upstream.py", discovery)
        self.assertIn("write-reviews:", discovery)
        self.assertIn("Upload direct upstream report", discovery)
        self.assertIn("Upload direct candidate review", discovery)
        self.assertIn("artifact-ids: ${{ needs.discover.outputs.upstream_report_id }},${{ needs.discover.outputs.candidate_review_id }}", discovery)
        self.assertIn("merge-multiple: true", discovery)
        for path in workflows.glob("*.yml"):
            with self.subTest(workflow=path.name):
                self.assertNotIn("-f publish=true", path.read_text())


    def test_noctalia_source_ref_shell_safety(self):
        source = (
            ROOT / ".github/workflows/publish-noctalia-custom.yml"
        ).read_text()

        for name in ("Candidate summary", "Publication summary"):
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


class StructuredTransportPolicyTests(unittest.TestCase):
    UPLOAD = (
        "actions/upload-artifact@"
        "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
    )

    DOWNLOAD = (
        "actions/download-artifact@"
        "9000827ccba6bdab643e8b6fd33ac0654aef8333"
    )

    OUTPUTS = {
        "transport_ids":
            "${{ steps.transport-bind.outputs.artifact_ids }}",
        "transport_count":
            "${{ steps.transport-prepare.outputs.count }}",
        "transport_digest":
            "${{ steps.transport-prepare.outputs.manifest_sha256 }}",
        "transport_attempt":
            "${{ steps.transport-prepare.outputs.producer_attempt }}",
        "transport_version":
            "${{ steps.transport-prepare.outputs.transport_version }}",
    }

    @classmethod
    def setUpClass(cls):
        from test_workflow_credentials import load_workflow
        from test_composite_transport_policy import load_action

        cls.documents = {
            path.name: {
                "filename": path.name,
                "workflow": load_workflow(path.read_text()),
                "upload": load_action("upload-candidate"),
                "receive": load_action("receive-candidate"),
            }
            for path in sorted(
                (ROOT / ".github/workflows").glob("publish-*.yml")
            )
        }

    def verify_transport(self, document):
        from test_composite_transport_policy import verify_structure
        from test_composite_callers import verify_callers

        filename = document["filename"]
        workflow = document["workflow"]
        upload = document["upload"]
        receive = document["receive"]

        self.assertEqual(workflow["cache-mode"], "none")

        try:
            verify_callers(filename, workflow)
            verify_structure("upload-candidate", upload)
            verify_structure("receive-candidate", receive)
        except (ValueError, KeyError, TypeError) as error:
            self.fail(str(error))

        producer_steps = upload["runs"]["steps"]
        consumer_steps = receive["runs"]["steps"]

        prepare = producer_steps[0]
        binding = producer_steps[-1]
        guard = consumer_steps[0]
        reconstruct = consumer_steps[-1]

        self.assertEqual(prepare["id"], "transport-prepare")
        self.assertEqual(binding["id"], "transport-bind")

        self.assertIn("package_transport.py prepare", prepare["run"])
        self.assertIn("transport_version=", prepare["run"])

        self.assertEqual(
            prepare["env"],
            {
                "TRANSPORT_FAMILY": "${{ inputs.family }}",
                "TRANSPORT_VERSION": "${{ inputs.version }}",
            },
        )

        self.assertIn('--family "$TRANSPORT_FAMILY"', prepare["run"])
        self.assertIn('--version "$TRANSPORT_VERSION"', prepare["run"])

        expected_env = {
            "TRANSPORT_COUNT":
                "${{ steps.transport-prepare.outputs.count }}",
            "MANIFEST_ID":
                "${{ steps.transport-manifest.outputs.artifact-id }}",
        }

        for slot in range(1, 7):
            expected_env[f"SLOT_{slot}"] = (
                "${{ steps.transport-slot-"
                f"{slot}.outputs.artifact-id"
                " }}"
            )
            self.assertIn(
                f'--slot-{slot} "$SLOT_{slot}"',
                binding["run"],
            )

        self.assertEqual(binding["env"], expected_env)
        self.assertIn("package_transport.py bind", binding["run"])

        expected_env = {
            "TRANSPORT_FAMILY": "${{ inputs.family }}",
            "TRANSPORT_IDS": "${{ inputs.artifact_ids }}",
            "TRANSPORT_COUNT": "${{ inputs.count }}",
            "TRANSPORT_DIGEST": "${{ inputs.manifest_sha256 }}",
            "TRANSPORT_ATTEMPT": "${{ inputs.producer_attempt }}",
            "TRANSPORT_VERSION": "${{ inputs.version }}",
        }

        self.assertEqual(guard["env"], expected_env)
        self.assertEqual(reconstruct["env"], expected_env)

        self.assertIn("verify_artifact_ids", guard["run"])
        self.assertIn("validate_identity_values", guard["run"])
        self.assertIn("package_transport.py receive", reconstruct["run"])

        for argument in (
            '--family "$TRANSPORT_FAMILY"',
            '--version "$TRANSPORT_VERSION"',
            '--attempt "$TRANSPORT_ATTEMPT"',
            '--manifest-sha256 "$TRANSPORT_DIGEST"',
            '--artifact-ids "$TRANSPORT_IDS"',
            "--destination /tmp/w01-package-transport/validated",
        ):
            self.assertIn(argument, reconstruct["run"])

        for step in (prepare, binding, guard, reconstruct):
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", step)

    def test_all_publisher_transport_contracts(self):
        self.assertTrue(self.documents)

        for name, document in self.documents.items():
            with self.subTest(workflow=name):
                self.verify_transport(document)

    def test_transport_policy_rejects_regressions(self):
        import copy

        original = self.documents["publish-thunar.yml"]

        for mutation in (
            "download-by-name",
            "decompression-enabled",
            "digest-warning",
            "missing-slot",
            "mutable-upload",
            "archive-upload",
            "unbound-attempt",
            "ignored-bind-failure",
            "ignored-receive-failure",
            "unconditional-download",
            "missing-guard",
        ):
            with self.subTest(mutation=mutation):
                document = copy.deepcopy(original)

                producer = document["upload"]["runs"]["steps"]
                consumer = document["receive"]["runs"]["steps"]

                download = consumer[1]
                slot = producer[6]
                binding = producer[-1]
                reconstruct = consumer[-1]

                if mutation == "download-by-name":
                    download["with"]["name"] = "candidate"
                    del download["with"]["artifact-ids"]

                elif mutation == "decompression-enabled":
                    download["with"]["skip-decompress"] = False

                elif mutation == "digest-warning":
                    download["with"]["digest-mismatch"] = "warn"

                elif mutation == "missing-slot":
                    producer.remove(slot)

                elif mutation == "mutable-upload":
                    slot["uses"] = "actions/upload-artifact@v7"

                elif mutation == "archive-upload":
                    slot["with"]["archive"] = True

                elif mutation == "unbound-attempt":
                    document["workflow"]["jobs"]["validate"]["outputs"][
                        "transport_attempt"
                    ] = "${{ github.run_attempt }}"

                elif mutation == "ignored-bind-failure":
                    binding["continue-on-error"] = True

                elif mutation == "ignored-receive-failure":
                    reconstruct["continue-on-error"] = True

                elif mutation == "unconditional-download":
                    download["if"] = "${{ always() }}"

                elif mutation == "missing-guard":
                    consumer.pop(0)

                else:
                    self.fail(mutation)

                with self.assertRaises(AssertionError):
                    self.verify_transport(document)


if __name__ == "__main__":
    unittest.main()
