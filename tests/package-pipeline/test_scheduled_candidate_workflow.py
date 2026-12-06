import os
import subprocess
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/check-package-upstream.yml"


class ScheduledCandidateWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = WORKFLOW.read_text()
        cls.job = cls.source.split(
            "\n  write-reviews:\n", 1
        )[1]

    def test_manual_discovery_remains_read_only(self):
        discovery = self.source.split(
            "\n  write-reviews:\n", 1
        )[0]

        self.assertIn(
            "Evaluate candidate review history", discovery
        )
        self.assertNotIn(
            "CANDIDATE_ISSUE_WRITE_ENABLED", discovery
        )
        self.assertNotIn(
            "issues: write", discovery
        )

    def test_writer_is_schedule_only(self):
        self.assertIn(
            "if: ${{ github.repository == 'T4T3Z0R/packages' && github.ref == 'refs/heads/main' && (github.event_name == 'schedule') }}",
            self.job,
        )
        self.assertIn("needs: discover", self.job)

    def test_writer_permissions_and_serialization(self):
        self.assertEqual(
            self.source.count("      issues: write"), 1
        )
        self.assertNotIn("contents: write", self.job)
        self.assertIn(
            "group: package-candidate-issue-writes",
            self.job,
        )
        self.assertIn(
            "cancel-in-progress: false", self.job
        )

        manual = (
            ROOT / ".github/workflows/"
            "create-package-candidate-review.yml"
        ).read_text()

        self.assertIn(
            "group: package-candidate-issue-writes",
            manual,
        )

    def test_authorization_guard_executes(self):
        section = self.job.split(
            "      - name: Verify scheduled authorization\n", 1
        )[1].split(
            "      - name: Install discovery dependencies\n", 1
        )[0]

        script = textwrap.dedent(
            section.split("        run: |\n", 1)[1]
        )

        env = dict(os.environ)
        env.update({
            "GITHUB_EVENT_NAME": "schedule",
            "GITHUB_REPOSITORY": "T4T3Z0R/packages",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_RUN_ATTEMPT": "1",
        })

        def execute(values):
            return subprocess.run(
                ["bash"],
                input=script,
                text=True,
                capture_output=True,
                env=values,
            )

        success = execute(env)
        self.assertEqual(
            success.returncode, 0, success.stderr
        )

        for key, invalid in {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "other/repo",
            "GITHUB_REF": "refs/heads/feature",
            "GITHUB_RUN_ATTEMPT": "2",
        }.items():
            with self.subTest(rejected=key):
                changed = dict(env)
                changed[key] = invalid
                self.assertNotEqual(
                    execute(changed).returncode, 0
                )

    def test_discovery_evidence_is_same_run(self):
        self.assertEqual(
            self.source.count(
                "name: ${{ steps.prepare-discovery.outputs.diagnostic_name }}"
            ), 1
        )
        self.assertIn(
            "artifact-ids: ${{ needs.discover.outputs.upstream_report_id }},"
            "${{ needs.discover.outputs.candidate_review_id }}",
            self.job,
        )
        self.assertIn("skip-decompress: true", self.job)
        self.assertIn("digest-mismatch: error", self.job)
        self.assertIn('test "$PRODUCER_ATTEMPT" = 1', self.job)
        self.assertIn(
            "/tmp/w01-discovery-transport/scheduled-input/upstream-report.json",
            self.job,
        )
        self.assertIn(
            "/tmp/w01-discovery-transport/scheduled-input/candidate-review.json",
            self.job,
        )
        self.assertIn(
            'branches/main', self.job
        )

    def test_private_discovery_transport_boundaries(self):
        root = "/tmp/w01-discovery-transport"

        producer = self.source.split(
            "      - name: Prepare direct discovery transport\n", 1
        )[1].split(
            "      - name: Upload discovery report\n", 1
        )[0]

        receiver = self.job.split(
            "      - name: Require exact discovery artifact identities\n",
            1,
        )[1].split(
            "      - name: Download discovery evidence\n", 1
        )[0]

        for section in (producer, receiver):
            lines = [line.strip() for line in section.splitlines()]

            for guard in (
                "test ! -L /tmp",
                "test -d /tmp",
                """test "$(stat -c '%u' /tmp)" = 0""",
                "test -k /tmp",
                f"mkdir -m 700 -- {root}",
                f"""test "$(stat -c '%u:%a' {root})" = "$(id -u):700" """.strip(),
            ):
                self.assertEqual(lines.count(guard), 1, guard)

        self.assertNotIn("RUNNER_TEMP", self.source)
        self.assertNotIn("runner.temp", self.source)

        self.assertIn(
            f"mkdir -m 700 -- {root}/source",
            producer,
        )
        self.assertIn(
            f"--source {root}/source",
            producer,
        )
        self.assertIn(
            f'--destination "{root}/discovery-direct"',
            producer,
        )
        self.assertIn(
            f'mkdir -m 700 -- "{root}/discovery-direct"',
            receiver,
        )
        self.assertIn(
            f"test ! -L {root}/scheduled-input",
            receiver,
        )
        self.assertIn(
            f'--source "{root}/discovery-direct"',
            self.job,
        )
        self.assertIn(
            f"--destination {root}/scheduled-input",
            self.job,
        )

        for report in (
            "upstream_report_filename",
            "candidate_review_filename",
        ):
            self.assertIn(
                f"path: {root}/discovery-direct/"
                + "${{ steps.prepare-discovery.outputs."
                + report + " }}",
                self.source,
            )

        self.assertIn(
            f"path: {root}/discovery-direct\n",
            self.job,
        )

    def test_fresh_snapshot_precedes_issue_creation(self):
        self.assertIn(
            "verify_scheduled_snapshot.py", self.job
        )
        self.assertIn(
            "fresh-upstream-report.json", self.job
        )
        self.assertLess(
            self.job.index(
                "Revalidate upstream before candidate writes"
            ),
            self.job.index(
                "Create missing reviews with fresh history checks"
            ),
        )
        self.assertIn(
            "branches/main", self.job
        )

    def test_writer_and_verifier_are_separate(self):
        self.assertEqual(
            self.job.count(
                'CANDIDATE_ISSUE_WRITE_ENABLED: "1"'
            ), 1
        )
        self.assertIn(
            "run_candidate_reviews.py", self.job
        )
        self.assertIn(
            "verify_candidate_batch.py", self.job
        )
        self.assertLess(
            self.job.index("run_candidate_reviews.py"),
            self.job.index("verify_candidate_batch.py"),
        )
        self.assertIn(
            "created-review-issues.json", self.job
        )
        self.assertNotIn("makepkg", self.job)
        self.assertNotIn("publish-repository.sh", self.job)
        self.assertNotIn("sign-approved-repository.sh", self.job)
        self.assertNotIn("publish-verified-repository.sh", self.job)
        self.assertNotIn(
            "api.pushover.net", self.job
        )


class DiscoveryTransportTests(unittest.TestCase):
    def setUp(self):
        import sys
        import tempfile

        sys.path.insert(
            0, str(ROOT / "scripts/package-pipeline")
        )

        import discovery_transport

        self.transport = discovery_transport

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)
        self.source = self.root / "source"
        self.direct = self.root / "direct"
        self.destination = self.root / "received"

        self.source.mkdir(mode=0o700)

        for _, name in self.transport.DOCUMENTS:
            (self.source / name).write_bytes(b"[]\n")

    def prepare(self, attempt="1"):
        return self.transport.prepare(
            self.source,
            self.direct,
            run="12345",
            attempt=attempt,
        )

    def receive(self, outputs, attempt="1"):
        self.transport.receive(
            self.direct,
            self.destination,
            run="12345",
            attempt=attempt,
            digests={
                key: outputs[f"{key}_sha256"]
                for key, _ in self.transport.DOCUMENTS
            },
        )

    def test_roundtrip(self):
        outputs = self.prepare()
        self.receive(outputs)

        for _, name in self.transport.DOCUMENTS:
            path = self.destination / name

            self.assertEqual(path.read_bytes(), b"[]\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_retry_names(self):
        first = self.transport.filenames("12345", "1")
        second = self.transport.filenames("12345", "2")

        self.assertFalse(
            set(first.values()) & set(second.values())
        )

        outputs = self.prepare("2")

        self.assertEqual(
            outputs["diagnostic_name"],
            "upstream-report-12345-2",
        )

    def test_first_attempt_diagnostic_name(self):
        self.assertEqual(
            self.prepare()["diagnostic_name"],
            "upstream-report-12345",
        )

    def test_wrong_attempt(self):
        outputs = self.prepare()

        with self.assertRaises(ValueError):
            self.receive(outputs, "2")

        self.assertFalse(self.destination.exists())

    def test_extra_artifact(self):
        outputs = self.prepare()
        (self.direct / "extra.json").write_bytes(b"[]")

        with self.assertRaises(ValueError):
            self.receive(outputs)

        self.assertFalse(self.destination.exists())

    def test_missing_artifact(self):
        outputs = self.prepare()
        (self.direct / outputs["upstream_report_filename"]).unlink()

        with self.assertRaises(ValueError):
            self.receive(outputs)

    def test_digest_mismatch(self):
        outputs = self.prepare()

        path = self.direct / outputs["upstream_report_filename"]
        path.write_bytes(b'[{"changed":true}]\n')

        with self.assertRaises(ValueError):
            self.receive(outputs)

        self.assertFalse(self.destination.exists())

    def test_oversized_document(self):
        path = self.source / "upstream-report.json"

        path.write_bytes(
            b" " * (self.transport.MAX_DOCUMENT_BYTES + 1)
        )

        with self.assertRaises(ValueError):
            self.prepare()

        self.assertFalse(self.direct.exists())

    def test_symlink_rejected(self):
        outputs = self.prepare()
        path = self.direct / outputs["upstream_report_filename"]

        path.unlink()
        path.symlink_to(self.source / "upstream-report.json")

        with self.assertRaises((OSError, ValueError)):
            self.receive(outputs)

    def test_hardlink_rejected(self):
        outputs = self.prepare()

        os.link(
            self.direct / outputs["upstream_report_filename"],
            self.root / "another-link",
        )

        with self.assertRaises(ValueError):
            self.receive(outputs)

    def test_duplicate_json_key(self):
        path = self.source / "upstream-report.json"
        path.write_bytes(b'[{"x":1,"x":2}]')

        with self.assertRaises(ValueError):
            self.prepare()

    def test_invalid_structure(self):
        path = self.source / "candidate-review.json"
        path.write_bytes(b'{"invalid":true}')

        with self.assertRaises(ValueError):
            self.prepare()

    def test_destination_collision(self):
        outputs = self.prepare()
        self.destination.mkdir(mode=0o700)

        marker = self.destination / "preserve"
        marker.write_bytes(b"preserved")

        with self.assertRaises(FileExistsError):
            self.receive(outputs)

        self.assertEqual(marker.read_bytes(), b"preserved")


if __name__ == "__main__":
    unittest.main()
