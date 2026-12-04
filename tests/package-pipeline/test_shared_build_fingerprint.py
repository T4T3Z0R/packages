"""Prove shared build helpers participate in validation identity."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from package_fingerprint import SUPPORTED, fingerprint


class SharedBuildFingerprintTests(unittest.TestCase):
    def test_nested_shared_helper_invalidates_fingerprints(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory) / "repository"

            subprocess.run(
                [
                    "git", "clone", "--quiet",
                    "--no-local", "--no-hardlinks",
                    str(ROOT), str(checkout),
                ],
                check=True,
            )

            def git(*arguments):
                return subprocess.check_output(
                    ["git", "-C", str(checkout), *arguments],
                    text=True,
                ).strip()

            original = git("rev-parse", "HEAD")

            before = {
                package: fingerprint(
                    checkout, original, package
                )
                for package in SUPPORTED
            }

            helper = (
                checkout
                / "scripts/package-pipeline/build"
                / "prepare-builder-workspace.sh"
            )

            self.assertTrue(helper.is_file())

            helper.write_bytes(
                helper.read_bytes()
                + b"\n# Fingerprint regression fixture.\n"
            )

            # Uncommitted changes must not alter historical identity.
            for package, digest in before.items():
                with self.subTest(package=package, phase="dirty"):
                    self.assertEqual(
                        fingerprint(checkout, original, package),
                        digest,
                    )

            git("add", str(helper))

            git(
                "-c", "user.name=Fingerprint Fixture",
                "-c", "user.email=fixture@invalid.example",
                "-c", "commit.gpgsign=false",
                "-c", "core.hooksPath=/dev/null",
                "commit", "--quiet",
                "-m", "Change shared build helper",
            )

            modified = git("rev-parse", "HEAD")

            self.assertNotEqual(original, modified)

            for package, digest in before.items():
                with self.subTest(package=package, phase="committed"):
                    self.assertNotEqual(
                        fingerprint(checkout, modified, package),
                        digest,
                    )

                    self.assertEqual(
                        fingerprint(checkout, original, package),
                        digest,
                    )


if __name__ == "__main__":
    unittest.main()
