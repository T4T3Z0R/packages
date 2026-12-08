import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "scripts/package-pipeline"
PASSWORD = "W01-E-disposable-test-only"


class SigningLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="w01-e-", dir="/tmp"
        )
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.home = self.root / "fixture-gpg"
        self.home.mkdir(mode=0o700)

        self.env = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "HOME": str(self.root),
            "GNUPGHOME": str(self.home),
        }

        self.addCleanup(self.command, [
            "gpgconf", "--homedir", str(self.home),
            "--kill", "all",
        ])

        self.gpg = [
            "gpg", "--batch", "--yes",
            "--pinentry-mode", "loopback",
            "--passphrase", PASSWORD,
        ]

        def generate(uid):
            self.command(self.gpg + [
                "--quick-generate-key", uid,
                "ed25519", "cert", "1d",
            ])

            records = self.command(self.gpg + [
                "--with-colons", "--list-secret-keys", uid,
            ]).stdout

            primary = next(
                line.split(":")[9]
                for line in records.splitlines()
                if line.startswith("fpr:")
            )

            self.command(self.gpg + [
                "--quick-add-key", primary,
                "ed25519", "sign", "1d",
            ])

            records = self.command(self.gpg + [
                "--with-colons", "--list-secret-keys", uid,
            ]).stdout

            fingerprints = [
                line.split(":")[9]
                for line in records.splitlines()
                if line.startswith("fpr:")
            ]

            self.assertEqual(len(fingerprints), 2)
            return tuple(fingerprints)

        primary, self.subkey = generate("Disposable Signing Test")
        other, _ = generate("Disposable Unauthorized Test")

        def export(mode, *keys):
            return self.command(
                self.gpg + ["--armor", mode, *keys]
            ).stdout

        self.public = export("--export", primary)
        self.secret = export("--export-secret-subkeys", primary)
        self.other = export("--export-secret-subkeys", other)
        self.full = export("--export-secret-keys", primary)
        self.combined = export(
            "--export-secret-subkeys", primary, other
        )

        self.agent = self.agent_pid(self.home)
        self.assertIsNotNone(self.agent)

        self.workspace = self.root / "workspace"
        self.workspace.mkdir()

        self.helpers = self.workspace / "helpers"
        self.helpers.mkdir()

        for name in (
            "isolated-gnupg.sh",
            "sign-approved-repository.sh",
            "publish-verified-repository.sh",
        ):
            shutil.copyfile(
                PIPELINE / name, self.helpers / name
            )

        (self.helpers / "live_publication.py").write_text(
            "import sys\nassert sys.argv[1:] == ['signing-inputs']\n"
        )

        keydir = self.workspace / "arch/keys"
        keydir.mkdir(parents=True)

        (keydir / "t4t3z0r-package-signing.asc").write_text(
            self.public
        )

        (self.helpers / "assemble-repository.sh").write_text(
            """#!/usr/bin/env bash
set -euo pipefail
[[ "$(stat -c '%a' "$GNUPGHOME")" == 700 ]]
[[ ! -v ARCH_REPO_SIGNING_KEY ]]
case "${TEST_MODE:-success}" in
    failure) exit 42 ;;
    termination) kill -TERM "$PPID"; exit 0 ;;
esac
printf 'Disposable database\\n' > test-database
printf '%s' "$ARCH_REPO_SIGNING_PASSPHRASE" |
    gpg --batch --yes --pinentry-mode loopback \\
        --passphrase-fd 0 --local-user "${SIGNING_SUBKEY}!" \\
        --output test-database.sig --detach-sign test-database
"""
        )

        (self.helpers / "publish-repository.sh").write_text(
            """#!/usr/bin/env bash
set -euo pipefail
[[ "$(stat -c '%a' "$GNUPGHOME")" == 700 ]]
[[ ! -v ARCH_REPO_SIGNING_KEY ]]
[[ ! -v ARCH_REPO_SIGNING_PASSPHRASE ]]
records="$(gpg --batch --with-colons --list-secret-keys)"
! grep -Eq '^(sec|ssb):' <<< "$records"
gpg --batch --verify test-database.sig test-database
if [[ "${TEST_MODE:-success}" == failure ]]; then exit 43; fi
"""
        )

        self.name = "fixture-1.0-1-x86_64.pkg.tar.zst"
        directory = self.workspace / "package-output"
        directory.mkdir()

        self.package = directory / self.name
        self.package.write_bytes(b"Harmless test payload\n")

    def command(self, args, env=None, check=True, cwd=None):
        return subprocess.run(
            args,
            env=self.env if env is None else env,
            cwd=cwd or self.root,
            capture_output=True,
            text=True,
            check=check,
            timeout=120,
        )

    def agent_pid(self, home):
        result = self.command([
            "gpg-connect-agent",
            "--homedir", str(home),
            "--no-autostart", "GETINFO pid", "/bye",
        ], check=False)

        match = re.search(r"^D ([0-9]+)$", result.stdout, re.M)
        return int(match.group(1)) if match else None

    def check_cleanup(self, result):
        match = re.search(
            r"^Initialized isolated GnuPG home: "
            r"(/tmp/package-gpg\.[A-Za-z0-9]+)$",
            result.stdout,
            re.M,
        )

        self.assertIsNotNone(match, result.stdout + result.stderr)

        home = Path(match.group(1))

        socket = Path(self.command([
            "gpgconf", "--homedir", str(home),
            "--list-dirs", "agent-socket",
        ]).stdout.strip())

        self.assertFalse(home.exists())
        self.assertFalse(home.is_symlink())
        self.assertFalse(socket.is_socket())
        self.assertIsNone(self.agent_pid(home))
        self.assertEqual(self.agent_pid(self.home), self.agent)

    def run_case(
        self, expected, overrides=None, publication=False
    ):
        env = {
            **self.env,
            "GITHUB_WORKSPACE": str(self.workspace),
            "SIGNING_SUBKEY": self.subkey,
            "PACKAGE_FILE": self.name,
        }

        if publication:
            helper = "publish-verified-repository.sh"
        else:
            helper = "sign-approved-repository.sh"

            env.update({
                "ARCH_REPO_SIGNING_KEY": self.secret,
                "ARCH_REPO_SIGNING_PASSPHRASE": PASSWORD,
            })

            Path(str(self.package) + ".sig").unlink(
                missing_ok=True
            )

        env.update(overrides or {})

        result = self.command(
            ["bash", str(self.helpers / helper)],
            env=env,
            check=False,
            cwd=self.workspace,
        )

        if expected is None:
            self.assertNotEqual(result.returncode, 0)
        else:
            self.assertEqual(
                result.returncode, expected,
                result.stdout + result.stderr,
            )

        self.check_cleanup(result)

    def test_signing_lifecycle(self):
        for label, expected, overrides in (
            ("wrong-key", None, {
                "ARCH_REPO_SIGNING_KEY": self.other,
            }),
            ("additional-keys", None, {
                "ARCH_REPO_SIGNING_KEY": self.combined,
            }),
            ("primary-key", None, {
                "ARCH_REPO_SIGNING_KEY": self.full,
            }),
            ("public-only", None, {
                "ARCH_REPO_SIGNING_KEY": self.public,
            }),
            ("wrong-passphrase", None, {
                "ARCH_REPO_SIGNING_PASSPHRASE": "incorrect",
            }),
            ("duplicate-package", None, {
                "ADDITIONAL_PACKAGE_FILES": self.name,
            }),
            ("assembly-failure", 42, {
                "TEST_MODE": "failure",
            }),
            ("termination", 143, {
                "TEST_MODE": "termination",
            }),
            ("success", 0, {}),
        ):
            with self.subTest(case=label):
                self.run_case(expected, overrides)

        for payload in (
            self.package,
            self.workspace / "test-database",
        ):
            result = self.command(self.gpg + [
                "--status-fd", "1",
                "--verify", str(payload) + ".sig", str(payload),
            ])

            self.assertEqual(
                re.findall(
                    r"^\[GNUPG:\] VALIDSIG ([A-F0-9]+) ",
                    result.stdout,
                    re.M,
                ),
                [self.subkey],
            )

        self.run_case(0, publication=True)
        self.run_case(
            43, {"TEST_MODE": "failure"}, publication=True
        )


if __name__ == "__main__":
    unittest.main()
