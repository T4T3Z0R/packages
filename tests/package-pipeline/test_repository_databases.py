"""Repository database validation and receiver regressions."""

import importlib.util
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "scripts/package-pipeline"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(
        name, PIPELINE / filename
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


VALIDATOR = load(
    "repository_validator",
    "validate-repository-databases.py",
)

RECEIVER = load(
    "repository_receiver",
    "receive-repository-databases.py",
)


class PortableDatabaseTests(unittest.TestCase):
    def test_pkginfo_parser(self):
        fields = VALIDATOR.read_pkginfo(
            b"pkgname = fixture\n"
            b"pkgver = 1.0-1\n"
            b"arch = any\n"
            b"size = 128\n"
            b"depend = bash\n"
            b"depend = glibc>=2.40\n"
        )

        self.assertEqual(
            fields["depend"],
            ["bash", "glibc>=2.40"],
        )

    def test_pkginfo_mutations(self):
        original = (
            b"pkgname = fixture\n"
            b"pkgver = 1.0-1\n"
            b"arch = any\n"
            b"size = 128\n"
        )

        mutations = (
            original + b"pkgname = another\n",
            original.replace(b"arch = any\n", b""),
            original + b"malformed\n",
            original + b"\x00\n",
            original + b"\xff\n",
            original.replace(b"128\n", b"128\r\n"),
        )

        for value in mutations:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    VALIDATOR.read_pkginfo(value)

    def test_record_parser(self):
        self.assertEqual(
            VALIDATOR.read_record(
                b"%NAME%\nfixture\n\n"
                b"%DEPENDS%\nbash\nglibc\n\n"
            ),
            {
                "NAME": ["fixture"],
                "DEPENDS": ["bash", "glibc"],
            },
        )

    def test_record_mutations(self):
        for value in (
            b"%NAME%\nfixture\n\n%NAME%\nother\n",
            b"%NAME%\n",
            b"NAME\nfixture\n",
            b"%NAME%\nfixture\x00\n",
            b"%NAME%\nfixture\r\n",
            b"%NAME%\n\xff\n",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    VALIDATOR.read_record(value)


@unittest.skipUnless(
    os.environ.get("PACKAGE_PIPELINE_NATIVE_TESTS") == "1",
    "Native Arch qualification required",
)
class NativeDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)

        for tool in (
            "repo-add", "bsdtar", "zstd",
            "setpriv", "setfacl", "getfacl",
        ):
            self.assertIsNotNone(shutil.which(tool), tool)

        self.temp = tempfile.TemporaryDirectory(
            prefix="w01-database-test.",
            dir="/var/lib",
        )

        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.root.chmod(0o711)

        self.input = self.root / "input"
        self.input.mkdir(mode=0o755)

        self.original = self.root / "original"
        self.original.mkdir(mode=0o700)

        self.keyring = self.root / "keyring"
        self.keyring.mkdir(mode=0o700)

        self.package = "fixture-1.0-1-any.pkg.tar.zst"

        build = self.root / "build"
        build.mkdir()

        (build / ".PKGINFO").write_text(
            "pkgname = fixture\n"
            "pkgbase = fixture\n"
            "pkgver = 1.0-1\n"
            "pkgdesc = Disposable database fixture\n"
            "url = https://example.invalid\n"
            "builddate = 1\n"
            "packager = Pipeline Fixture\n"
            "size = 128\n"
            "arch = any\n"
            "license = MIT\n"
            "depend = bash\n"
            "depend = glibc>=2.40\n"
            "optdepend = python: optional support\n"
            "provides = fixture-virtual\n"
            "conflict = fixture-old\n"
            "replaces = fixture-legacy\n"
            "makedepend = gcc\n"
            "checkdepend = diffutils\n"
        )

        (build / "usr/bin").mkdir(parents=True)

        (build / "usr/bin/fixture").write_text(
            "#!/bin/sh\nexit 0\n"
        )

        self.command([
            "bsdtar", "-c", "--zstd",
            "-f", str(self.original / self.package),
            ".PKGINFO", "usr",
        ], cwd=build)

        (self.original / (self.package + ".sig")).write_bytes(
            b"Disposable synthetic signature bytes\n"
        )

        self.validator = self.root / "validator.py"

        shutil.copyfile(
            PIPELINE / "validate-repository-databases.py",
            self.validator,
        )

        self.validator.chmod(0o444)

    def command(self, args, cwd=None, check=True, **kwargs):
        result = subprocess.run(
            args,
            cwd=cwd or self.root,
            capture_output=True,
            timeout=300,
            **kwargs,
        )

        if check:
            self.assertEqual(
                result.returncode, 0,
                result.stdout + result.stderr,
            )

        return result

    def generate(self):
        result = self.command([
            "bash", "-euo", "pipefail", "-c",
            '''
source "$1"
export GNUPGHOME="$2"

generate_restricted_repository_databases \
    fixture-repo "$3" "$4"
''',
            "bash",
            str(PIPELINE / "restricted-candidate-inspection.sh"),
            str(self.keyring),
            str(PIPELINE / "receive-repository-databases.py"),
            self.package,
        ], cwd=self.original)

        self.assertIn(
            b"PASS: Independently verified 1 packages",
            result.stdout,
        )

        for filename in (
            self.package,
            self.package + ".sig",
            "fixture-repo.db",
            "fixture-repo.files",
        ):
            target = self.input / filename

            shutil.copyfile(
                self.original / filename,
                target,
            )

            target.chmod(0o444)

    def validate(self, expected=True, diagnostic=None):
        result = self.command([
            "setpriv",
            "--reuid=65533",
            "--regid=65533",
            "--clear-groups",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
            "env", "-i",
            "PATH=/usr/bin:/bin",
            "HOME=/nonexistent",
            "LANG=C.UTF-8",
            "/usr/bin/python3", "-I", "-B",
            str(self.validator),
            str(self.input),
            "fixture-repo",
        ], check=False, cwd="/")

        if expected:
            self.assertEqual(
                result.returncode, 0,
                result.stdout + result.stderr,
            )
        else:
            self.assertNotEqual(result.returncode, 0)

            if diagnostic is not None:
                self.assertIn(diagnostic, result.stderr)

        return result

    def rewrite(self, suffix, mutation):
        path = self.input / f"fixture-repo.{suffix}"

        raw = self.command([
            "zstd", "-q", "-d", "-c", str(path)
        ]).stdout

        output = io.BytesIO()

        with (
            tarfile.open(
                fileobj=io.BytesIO(raw), mode="r:"
            ) as source,
            tarfile.open(
                fileobj=output, mode="w",
                format=tarfile.USTAR_FORMAT,
            ) as target,
        ):
            for member in source:
                if member.isfile():
                    data = source.extractfile(member).read()
                else:
                    data = None

                result = mutation(member, data)

                if result is None:
                    continue

                member, data = result

                if data is not None:
                    member.size = len(data)

                    target.addfile(
                        member, io.BytesIO(data)
                    )
                else:
                    target.addfile(member)

        compressed = self.command(
            ["zstd", "-q", "-c"],
            input=output.getvalue(),
        ).stdout

        path.chmod(0o600)
        path.write_bytes(compressed)
        path.chmod(0o444)

    def test_restricted_process_boundaries(self):
        helper = str(
            PIPELINE / "restricted-candidate-inspection.sh"
        )

        probe = (
            "import os\n"
            "assert os.getuid() > 0\n"
            "assert os.getgid() > 0\n"
            "assert not os.getgroups()\n"
            "assert 'W01_SECRET_PROBE' not in os.environ\n"
            "try:\n"
            "    os.fstat(9)\n"
            "except OSError:\n"
            "    pass\n"
            "else:\n"
            "    raise AssertionError('Inherited descriptor')\n"
            "assert os.read(0, 1) == b''\n"
            "status = dict(line.split(':', 1) "
            "for line in open('/proc/self/status') "
            "if ':' in line)\n"
            "for name in ('CapInh', 'CapPrm', 'CapEff', "
            "'CapBnd', 'CapAmb'):\n"
            "    assert int(status[name], 16) == 0\n"
            "assert status['NoNewPrivs'].strip() == '1'\n"
            "print('restricted probe passed')\n"
        )

        result = self.command([
            "bash", "-euo", "pipefail", "-c",
            'source "$1"; '
            'export W01_SECRET_PROBE=disposable; '
            'exec 9</dev/null; '
            'inspect_candidate python3 -I -B -c "$2"',
            "bash", helper, probe,
        ], cwd="/")

        self.assertEqual(
            result.stdout,
            b"restricted probe passed\n",
        )

        for channel, amount in (
            ("stdout", 65),
            ("stderr", 1048577),
        ):
            with self.subTest(channel=channel):
                result = self.command([
                    "bash", "-euo", "pipefail", "-c",
                    'source "$1"; '
                    '_restricted_process '
                    '"$(id -u nobody)" '
                    '"$(id -g nobody)" '
                    '10 64 - closed '
                    'python3 -I -B -c "$2"',
                    "bash", helper,
                    "import sys; "
                    f"sys.{channel}.buffer.write(b'x' * {amount})",
                ], check=False, cwd="/")

                self.assertEqual(result.returncode, 125)

                self.assertIn(
                    (
                        "Restricted process "
                        + channel
                        + " limit exceeded"
                    ).encode(),
                    result.stderr,
                )

                self.assertLessEqual(
                    len(result.stdout), 64
                )

        result = self.command([
            "bash", "-euo", "pipefail", "-c",
            'source "$1"; inspect_candidate test 1 = 2',
            "bash", helper,
        ], check=False, cwd="/")

        self.assertEqual(result.returncode, 1)

    def test_complete_generation_and_validation(self):
        self.generate()
        self.validate()

    def test_modified_metadata_and_inventory(self):
        self.generate()

        originals = {
            suffix: (
                self.input / f"fixture-repo.{suffix}"
            ).read_bytes()
            for suffix in ("db", "files")
        }

        mutations = (
            (
                "dependency",
                b"glibc>=2.40",
                b"glibc>=9.99",
            ),
            (
                "filename",
                self.package.encode(),
                b"unexpected.pkg.tar.zst",
            ),
            (
                "signature",
                b"%PGPSIG%\n",
                b"%PGPSIG%\nZm9yZ2Vk\n",
            ),
            (
                "size",
                b"%CSIZE%\n",
                b"%CSIZE%\n0\n",
            ),
        )

        for name, old, new in mutations:
            with self.subTest(mutation=name):
                for suffix, raw in originals.items():
                    path = self.input / f"fixture-repo.{suffix}"
                    path.chmod(0o600)
                    path.write_bytes(raw)
                    path.chmod(0o444)

                    def alter(member, data):
                        if member.name.endswith("/desc"):
                            self.assertIn(old, data)
                            data = data.replace(old, new, 1)

                        return member, data

                    self.rewrite(suffix, alter)

                self.validate(
                    expected=False,
                    diagnostic=b"Package database metadata mismatch",
                )

        for suffix, raw in originals.items():
            path = self.input / f"fixture-repo.{suffix}"
            path.chmod(0o600)
            path.write_bytes(raw)
            path.chmod(0o444)

        self.rewrite(
            "files",
            lambda member, data: (
                member,
                data.replace(
                    b"usr/bin/fixture",
                    b"usr/bin/forged",
                ) if member.name.endswith("/files") else data,
            ),
        )

        self.validate(
            expected=False,
            diagnostic=b"Package database file inventory mismatch",
        )

    def test_missing_database_record(self):
        self.generate()

        self.rewrite(
            "db",
            lambda member, data: (
                None if member.name.endswith("/desc")
                else (member, data)
            ),
        )

        self.validate(
            expected=False,
            diagnostic=b"Incomplete database member inventory",
        )

    def test_receiver_rejects_unsafe_outputs(self):
        writer = int(
            self.command(["id", "-u", "nobody"]).stdout
        )

        group = int(
            self.command(["id", "-g", "nobody"]).stdout
        )

        for kind in (
            "symlink", "hardlink", "fifo",
            "directory", "empty", "wrong-owner",
        ):
            with self.subTest(kind=kind):
                source = self.root / f"source-{kind}"
                source.mkdir(mode=0o700)
                os.chown(source, writer, group)

                destination = self.root / f"dest-{kind}"
                destination.mkdir(mode=0o700)

                first = source / "fixture-repo.db.tar.zst"
                first.write_bytes(b"First database")
                os.chown(first, writer, group)

                second = source / "fixture-repo.files.tar.zst"

                if kind == "symlink":
                    second.symlink_to(first)
                    os.lchown(second, writer, group)

                elif kind == "hardlink":
                    os.link(first, second)

                elif kind == "fifo":
                    os.mkfifo(second)
                    os.chown(second, writer, group)

                elif kind == "directory":
                    second.mkdir()
                    os.chown(second, writer, group)

                elif kind == "empty":
                    second.touch()
                    os.chown(second, writer, group)

                elif kind == "wrong-owner":
                    second.write_bytes(b"Wrong owner")

                with self.assertRaises(ValueError):
                    RECEIVER.receive(
                        source,
                        destination,
                        "fixture-repo",
                        writer,
                    )

                self.assertEqual(
                    list(destination.iterdir()), []
                )


if __name__ == "__main__":
    unittest.main()
