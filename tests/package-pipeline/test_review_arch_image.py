import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))
from review_arch_image import REGISTRY, current_image, proposal, verified_digest

OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64


class ReviewArchImageTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.workflows = self.root / ".github/workflows"
        self.workflows.mkdir(parents=True)
        for name in ("one.yml", "two.yml"):
            (self.workflows / name).write_text(f"jobs:\n  example:\n    container:\n      image: {REGISTRY}@{OLD}\n")
        self.output = self.root / "evidence"

    def test_unchanged_does_not_generate_patch(self):
        with patch("review_arch_image.verified_digest", return_value=OLD) as verify:
            self.assertEqual(proposal(self.root, self.output), (REGISTRY + "@" + OLD,) * 2)
        verify.assert_called_once()
        self.assertFalse((self.output / "arch-image.patch").exists())

    def test_new_digest_requires_two_verifications_and_exact_patch(self):
        with patch("review_arch_image.verified_digest", side_effect=[NEW, NEW]) as verify:
            proposal(self.root, self.output)
        self.assertEqual([call.args[0] for call in verify.call_args_list], [REGISTRY + ":latest", REGISTRY + "@" + NEW])
        self.assertEqual(current_image(self.root), REGISTRY + "@" + OLD)
        subprocess.run(["git", "apply", "--check", str(self.output / "arch-image.patch")], cwd=self.root, check=True)
        subprocess.run(["git", "apply", str(self.output / "arch-image.patch")], cwd=self.root, check=True)
        self.assertEqual(current_image(self.root), REGISTRY + "@" + NEW)

    def test_mismatched_verification_fails_without_patch(self):
        with patch("review_arch_image.verified_digest", side_effect=[NEW, OLD]):
            with self.assertRaises(ValueError):
                proposal(self.root, self.output)
        self.assertFalse((self.output / "arch-image.patch").exists())
        self.assertEqual(current_image(self.root), REGISTRY + "@" + OLD)

    def test_mixed_or_mutable_pins_rejected(self):
        for ref in (REGISTRY + "@" + NEW, REGISTRY + ":latest", "docker.io/archlinux:latest"):
            with self.subTest(ref=ref):
                (self.workflows / "two.yml").write_text(f"      image: {ref}\n")
                with self.assertRaises(ValueError):
                    current_image(self.root)

    def test_cosign_failure_rejected(self):
        with patch("review_arch_image.subprocess.run", return_value=subprocess.CompletedProcess([], 1, b"", b"signature failure")):
            with self.assertRaises(RuntimeError):
                verified_digest(REGISTRY + ":latest", self.root / "signature.json")

    def test_signature_records(self):
        valid = {"critical": {"image": {"docker-manifest-digest": NEW}}}
        other = {"critical": {"image": {"docker-manifest-digest": OLD}}}
        invalid = {"critical": {"image": {"docker-manifest-digest": "invalid"}}}
        alternate = {"Critical": {"Image": {"Docker-manifest-digest": NEW}}}
        for records, expected in (([valid], NEW), ([alternate], NEW),
                                  ([], None), ([invalid], None), ([valid, other], None)):
            with self.subTest(records=records), patch("review_arch_image.subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(records).encode(), b"")):
                if expected:
                    self.assertEqual(verified_digest(REGISTRY + ":latest", self.root / "signature.json"), expected)
                else:
                    with self.assertRaises(ValueError):
                        verified_digest(REGISTRY + ":latest", self.root / "signature.json")

    def test_workflow_stays_read_only(self):
        source = (ROOT / ".github/workflows/review-arch-image.yml").read_text()
        self.assertIn("contents: read", source)
        self.assertIn("persist-credentials: false", source)
        self.assertIn("git apply --check", source)
        self.assertIn("github.ref == 'refs/heads/main'", source)
        for forbidden in (": write", "environment:", "ARCH_REPO_SIGNING", "gh pr create", "git push", "pull_request_target:"):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
