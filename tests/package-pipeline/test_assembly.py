"""Assembly rejection tests with explicit failure attribution."""

import os
import shutil
import subprocess
import tempfile
import unittest

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/package-pipeline/assemble-repository.sh"

FINGERPRINT = "A" * 40
PACKAGE = "yazi-1-1-x86_64.pkg.tar.zst"


@unittest.skipUnless(
    os.environ.get("PACKAGE_PIPELINE_NATIVE_TESTS") == "1",
    "Native Arch qualification required",
)
class AssemblyTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)

        for tool in ("bsdtar", "zstd", "setpriv", "python3"):
            self.assertIsNotNone(shutil.which(tool), tool)

        self.temp = tempfile.TemporaryDirectory(
            prefix="w01-assembly-test.",
            dir="/var/lib",
        )

        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        self.bin = self.root / "bin"
        self.bin.mkdir()

        self.output = self.root / "package-output"
        self.output.mkdir(mode=0o700)

        self.keyring = self.root / "gnupg"
        self.keyring.mkdir(mode=0o700)

        keydir = self.root / "arch/keys"
        keydir.mkdir(parents=True)

        (keydir / "t4t3z0r-package-signing.asc").write_text(
            "Disposable stub public key\n"
        )

        self.make_stub(
            "gpg",
            f"""
case " $* " in
    *" --show-keys "*)
        printf '%s\\n' 'fpr:::::::::{FINGERPRINT}:'
        ;;
    *" --verify "*)
        touch "$TEST_ROOT/signature-verification-called"
        if [ "$TEST_REJECT_SIGNATURE" = 1 ]; then
            exit 1
        fi
        printf '%s\\n' '[GNUPG:] VALIDSIG {FINGERPRINT}'
        ;;
    *)
        echo "Unexpected GPG operation" >&2
        exit 97
        ;;
esac
""",
        )

        self.make_stub(
            "gh",
            """
touch "$TEST_ROOT/gh-called"
echo "Unexpected remote access" >&2
exit 99
""",
        )

    def make_stub(self, name, body):
        path = self.bin / name

        path.write_text(
            "#!/bin/sh\nset -eu\n" + body + "\n"
        )

        path.chmod(0o755)

    def make_candidate(self, package_name="yazi"):
        build = self.root / "build"
        build.mkdir()

        (build / ".PKGINFO").write_text(
            f"pkgname = {package_name}\n"
            f"pkgbase = {package_name}\n"
            "pkgver = 1-1\n"
            "pkgdesc = Disposable assembly fixture\n"
            "arch = x86_64\n"
            "size = 0\n"
            "license = MIT\n"
        )

        package = self.output / PACKAGE

        subprocess.run(
            [
                "/usr/bin/bsdtar",
                "-c", "--zstd",
                "-f", str(package),
                ".PKGINFO",
            ],
            cwd=build,
            check=True,
            capture_output=True,
            timeout=60,
        )

        Path(str(package) + ".sig").write_bytes(
            b"Disposable signature fixture\n"
        )

    def run_script(
        self,
        name="yazi",
        filename=PACKAGE,
        reject_signature=False,
    ):
        env = {
            "PATH": str(self.bin) + ":/usr/bin:/bin",
            "HOME": str(self.root),
            "LANG": "C.UTF-8",
            "PACKAGE_NAME": name,
            "PACKAGE_FILE": filename,
            "TEST_ROOT": str(self.root),
            "TEST_REJECT_SIGNATURE": (
                "1" if reject_signature else "0"
            ),
            "RELEASE_TAG": "test-release",
            "REPO_NAME": "test-repo",
            "SIGNING_SUBKEY": FINGERPRINT,
            "ARCH_REPO_SIGNING_PASSPHRASE": "test-only",
            "GITHUB_WORKSPACE": str(self.root),
            "GNUPGHOME": str(self.keyring),
        }

        return subprocess.run(
            ["bash", str(SCRIPT)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def assert_rejected(self, result, reason, verified=False):
        self.assertNotEqual(
            result.returncode, 0,
            result.stdout + result.stderr,
        )

        self.assertIn(
            reason,
            result.stderr,
            result.stdout + result.stderr,
        )

        self.assertFalse(
            (self.root / "gh-called").exists()
        )

        self.assertFalse(
            (self.root / "archive-state.txt").exists()
        )

        self.assertFalse(
            (self.root / "repo-output").exists()
        )

        self.assertEqual(
            (
                self.root / "signature-verification-called"
            ).exists(),
            verified,
        )

    def test_missing_candidate(self):
        self.assert_rejected(
            self.run_script(),
            "Missing or unsafe candidate package",
        )

    def test_invalid_package_name(self):
        self.make_candidate()

        self.assert_rejected(
            self.run_script(name="../escape"),
            "Invalid PACKAGE_NAME",
        )

    def test_package_identity_mismatch(self):
        self.make_candidate()

        self.assert_rejected(
            self.run_script(name="ghostty"),
            "Candidate package identity mismatch",
            verified=True,
        )

    def test_missing_signature(self):
        self.make_candidate()

        (self.output / (PACKAGE + ".sig")).unlink()

        self.assert_rejected(
            self.run_script(),
            "Missing or unsafe candidate signature",
        )

    def test_rejected_signature(self):
        self.make_candidate()

        self.assert_rejected(
            self.run_script(reject_signature=True),
            "GPG verification failed",
            verified=True,
        )

    def test_candidate_symlink_rejected(self):
        self.make_candidate()

        package = self.output / PACKAGE
        target = self.root / "other-package"

        package.rename(target)
        package.symlink_to(target)

        self.assert_rejected(
            self.run_script(),
            "Missing or unsafe candidate package",
        )

    def test_signature_symlink_rejected(self):
        self.make_candidate()

        signature = self.output / (PACKAGE + ".sig")
        target = self.root / "other-signature"

        signature.rename(target)
        signature.symlink_to(target)

        self.assert_rejected(
            self.run_script(),
            "Missing or unsafe candidate signature",
        )


if __name__ == "__main__":
    unittest.main()
