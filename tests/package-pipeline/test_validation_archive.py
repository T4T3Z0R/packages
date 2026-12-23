import io
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from contextlib import redirect_stderr
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from validation_archive import copy_regular, extract_required
import validate_noctalia_candidate as validation
import validate_gameshell_candidate as gameshell


HELPER = "usr/libexec/noctalia/noctalia-pam-helper"


def archive_with(entries):
    buffer = io.BytesIO()

    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, kind, mode, data in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.mode = mode
            info.uid = 0
            info.gid = 0

            if kind == tarfile.REGTYPE:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                info.linkname = "/etc/passwd"
                archive.addfile(info)

    buffer.seek(0)
    return buffer


class ValidationArchiveTests(unittest.TestCase):
    def test_only_required_regular_files_are_materialized(self):
        stream = archive_with([
            ("./" + HELPER, tarfile.REGTYPE, 0o755, b"helper"),
            ("unrelated", tarfile.REGTYPE, 0o644, b"other"),
            ("outside", tarfile.SYMTYPE, 0o777, b""),
        ])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            extract_required(stream, root, {HELPER}, {HELPER})

            self.assertEqual((root / HELPER).read_bytes(), b"helper")
            self.assertFalse((root / "unrelated").exists())
            self.assertFalse((root / "outside").exists())

    def test_required_symlink_and_hardlink_are_rejected(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            with self.subTest(kind=kind):
                stream = archive_with([
                    (HELPER, kind, 0o755, b""),
                ])

                with tempfile.TemporaryDirectory() as directory:
                    with self.assertRaises(ValueError):
                        extract_required(
                            stream, directory, {HELPER}, {HELPER}
                        )

    def test_unexpected_helper_modes_are_rejected(self):
        for mode in (0o644, 0o777, 0o4755, 0o2755):
            with self.subTest(mode=mode):
                stream = archive_with([
                    (HELPER, tarfile.REGTYPE, mode, b"helper"),
                ])

                with tempfile.TemporaryDirectory() as directory:
                    with self.assertRaises(ValueError):
                        extract_required(
                            stream, directory, {HELPER}, {HELPER}
                        )

    def test_duplicate_required_members_are_rejected(self):
        stream = archive_with([
            (HELPER, tarfile.REGTYPE, 0o755, b"first"),
            ("./" + HELPER, tarfile.REGTYPE, 0o755, b"second"),
        ])

        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                extract_required(
                    stream, directory, {HELPER}, {HELPER}
                )

    def test_missing_required_member_is_rejected(self):
        stream = archive_with([])

        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                extract_required(
                    stream, directory, {HELPER}, {HELPER}
                )

    def test_regular_output_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package"
            path.write_bytes(b"candidate")

            output = io.BytesIO()
            copy_regular(path, output)

            self.assertEqual(output.getvalue(), b"candidate")

    def test_symlink_fifo_and_oversized_output_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            regular = root / "regular"
            regular.write_bytes(b"candidate")

            symlink = root / "symlink"
            symlink.symlink_to(regular)

            fifo = root / "fifo"
            os.mkfifo(fifo)

            with self.assertRaises(OSError):
                copy_regular(symlink, io.BytesIO())

            with self.assertRaises(ValueError):
                copy_regular(fifo, io.BytesIO())

            with self.assertRaises(ValueError):
                copy_regular(regular, io.BytesIO(), limit=1)


class ElfHeaderTests(unittest.TestCase):
    HEADER = (
        "  Class: ELF64\n"
        "  Data: 2's complement, little endian\n"
        "  Type: DYN (Position-Independent Executable file)\n"
        "  Machine: Advanced Micro Devices X86-64\n"
        "      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
    )

    def test_dynamic_executable_header(self):
        for header in (self.HEADER, self.HEADER.replace("DYN (Position-Independent Executable file)",
                                                       "EXEC (Executable file)")):
            with self.subTest(header=header), patch.object(
                validation.subprocess, "check_output", return_value=header
            ) as readelf:
                binary = Path("candidate")
                self.assertEqual(validation.elf_header(binary), header)
                readelf.assert_called_once_with(["readelf", "-W", "-h", "-l", binary], text=True)

    def test_invalid_object_type_architecture_and_interpreter(self):
        for header in (
            self.HEADER.replace("ELF64", "ELF32"),
            self.HEADER.replace("little endian", "big endian"),
            self.HEADER.replace("Advanced Micro Devices X86-64", "AArch64"),
            self.HEADER.replace("DYN (Position-Independent Executable file)", "REL (Relocatable file)"),
            self.HEADER.replace("DYN (Position-Independent Executable file)", "DYN (Shared object file)"),
            self.HEADER.split("      [Requesting", 1)[0],
            self.HEADER.replace("/lib64/ld-linux-x86-64.so.2", "/tmp/loader"),
            self.HEADER + self.HEADER.splitlines()[-1] + "\n",
        ):
            with self.subTest(header=header), patch.object(
                validation.subprocess, "check_output", return_value=header
            ):
                with self.assertRaises(ValueError):
                    validation.elf_header(Path("candidate"))


class InspectionEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work = self.root / "inspection"
        self.evidence = self.root / "evidence"
        self.diagnostics = self.root / "diagnostics"
        for directory in (self.work, self.evidence, self.diagnostics):
            directory.mkdir()
        self.enterContext(patch.object(validation, "ROOT", self.root))
        self.enterContext(patch.object(validation, "EVIDENCE", self.evidence))

    def transfer(self, user, *args, **kwargs):
        self.assertEqual(user, "inspectuser")
        self.assertEqual(args[:2], ("python3", "-I"))
        self.assertEqual(Path(args[2]).name, "validation_archive.py")
        self.assertEqual(args[4], "--limit")
        try:
            copy_regular(args[3], kwargs["stdout"], int(args[5]))
        except (OSError, ValueError) as error:
            raise subprocess.CalledProcessError(1, args) from error

    def test_exclusive_copy_preserves_existing_destination(self):
        destination = self.evidence / "PKGINFO"
        destination.write_bytes(b"original")
        with patch.object(validation, "as_user") as run:
            with self.assertRaises(FileExistsError):
                validation.copy_as("inspectuser", self.work / "PKGINFO", destination, 100)
            run.assert_not_called()
        self.assertEqual(destination.read_bytes(), b"original")

    def test_failed_copy_removes_only_its_partial_output(self):
        destination = self.evidence / "PKGINFO"
        def fail(user, *args, **kwargs):
            kwargs["stdout"].write(b"partial")
            raise subprocess.CalledProcessError(1, args)
        with patch.object(validation, "as_user", side_effect=fail):
            with self.assertRaises(subprocess.CalledProcessError):
                validation.copy_as("inspectuser", self.work / "PKGINFO", destination, 100)
        self.assertFalse(destination.exists())

    def test_failed_inspection_retains_safe_reports_only(self):
        failure = subprocess.CalledProcessError(42, ["inspect"])
        def run(user, *args, **kwargs):
            if args[:2] == ("python3", "-P"):
                self.assertEqual(user, "inspectuser")
                (self.work / "PKGINFO").write_bytes(b"metadata")
                (self.work / "ldd.txt").symlink_to(self.work / "PKGINFO")
                (self.work / "namcap-package.txt").write_bytes(b"x" * (1024 * 1024 + 1))
                kwargs["stdout"].write(b"inspection failed")
                raise failure
            return self.transfer(user, *args, **kwargs)
        with patch.object(validation, "as_user", side_effect=run), redirect_stderr(io.StringIO()):
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                validation.inspect_and_collect(validation.CUSTOM, self.root / "candidate", self.work)
        self.assertIs(caught.exception, failure)
        self.assertEqual(set(p.name for p in self.diagnostics.iterdir()), {"PKGINFO", "validation.log"})
        self.assertEqual((self.diagnostics / "PKGINFO").read_bytes(), b"metadata")
        self.assertEqual((self.diagnostics / "validation.log").read_bytes(), b"inspection failed")
        self.assertEqual(list(self.evidence.iterdir()), [])

    def test_success_requires_all_reports(self):
        def run(user, *args, **kwargs):
            if args[:2] == ("python3", "-P"):
                return
            return self.transfer(user, *args, **kwargs)
        (self.work / "package-info.txt").write_bytes(b"available")
        with patch.object(validation, "as_user", side_effect=run), redirect_stderr(io.StringIO()):
            with self.assertRaises(subprocess.CalledProcessError):
                validation.inspect_and_collect(validation.GREETER, self.root / "candidate", self.work)
        self.assertEqual(list(self.evidence.iterdir()), [])
        self.assertEqual((self.diagnostics / "package-info.txt").read_bytes(), b"available")

    def test_success_collects_complete_evidence_for_both_families(self):
        for family in (validation.CUSTOM, validation.GREETER):
            with self.subTest(family=family):
                reports = validation.reports_for(family)
                for name in reports:
                    (self.work / name).write_text(name)
                def run(user, *args, **kwargs):
                    if args[:2] == ("python3", "-P"):
                        return
                    return self.transfer(user, *args, **kwargs)
                with patch.object(validation, "as_user", side_effect=run):
                    validation.inspect_and_collect(family, self.root / "candidate", self.work)
                self.assertEqual({p.name for p in self.evidence.iterdir()}, reports)
                for path in self.evidence.iterdir():
                    self.assertEqual(path.read_text(), path.name)
                    path.unlink()


class AccountBoundaryTests(unittest.TestCase):
    def test_prepare_creates_both_accounts_before_checking_access(self):
        events = []
        with (
            patch.object(validation.os, "geteuid", return_value=0),
            patch.object(validation, "run", side_effect=lambda args: events.append(args)),
            patch.object(validation, "guard", side_effect=lambda user: events.append(user)),
        ):
            validation.prepare()
        self.assertEqual(events, [
            ["groupadd", "-g", "20001", "builduser"],
            ["useradd", "-m", "-u", "20001", "-g", "20001", "builduser"],
            ["groupadd", "-g", "20002", "inspectuser"],
            ["useradd", "-m", "-u", "20002", "-g", "20002", "inspectuser"],
            "builduser", "inspectuser",
        ])

    @unittest.skipUnless(os.environ.get("GAMESHELL_NATIVE_ISOLATION") == "1",
                         "requires explicitly enabled native account fixture")
    def test_native_accounts_guard_workspace_and_reject_writable_fixture(self):
        # Use the actual hosted checkout, not a mock of runuser or test -w.
        validation.prepare()
        for user, number in (("builduser", 20001), ("inspectuser", 20002)):
            account = validation.pwd.getpwnam(user)
            self.assertEqual((account.pw_uid, account.pw_gid), (number, number))
            validation.as_user(user, "test", "-r", Path(validation.__file__))
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            parent.chmod(0o755)
            workspace = parent / "workspace"
            workspace.mkdir(mode=0o755)
            os.chown(workspace, 20002, 20002)
            with (
                patch.object(validation, "ROOT", workspace),
                patch.object(validation, "INPUTS", workspace / "validation-input"),
                patch.object(validation, "EVIDENCE", workspace / "evidence"),
            ):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    validation.guard("inspectuser")
                self.assertEqual(caught.exception.cmd[-1], str(workspace))


class GameShellBoundaryTests(unittest.TestCase):
    def test_smoke_passes_only_exact_candidate_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate = root / "gameshell-0.6.0-1-any.pkg.tar.zst"
            candidate.write_bytes(b"candidate fixture")
            image = "sha256:" + "1" * 64
            digest = gameshell.digest(candidate)
            calls = []

            def run(args, **kwargs):
                calls.append(args)
                if args[1] == "build":
                    self.assertEqual(args, ["docker", "build", "--load", "--quiet", "-"])
                    self.assertTrue(kwargs["input"].startswith(
                        f"FROM {gameshell.current_image(ROOT)}\n".encode()))
                    self.assertIn(
                        b"--needed bash gawk gettext diffutils",
                        kwargs["input"],
                    )
                    self.assertNotIn(b"COPY", kwargs["input"])
                    return SimpleNamespace(stdout=(image + "\n").encode())
                self.assertEqual(args, [
                    "docker", "run", "--rm", "-i", "--pull=never", "--network=none",
                    "--security-opt=no-new-privileges", "--entrypoint", "/bin/bash",
                    image, "-euc", gameshell.SMOKE, "_", candidate.name, digest,
                ])
                self.assertEqual(kwargs["stdin"].read(), candidate.read_bytes())
                kwargs["stdout"].write(b"smoke output")

            with patch.object(gameshell, "run", side_effect=run):
                gameshell.smoke(candidate, digest, root / "log")
            self.assertEqual(len(calls), 2)
            self.assertEqual((root / "log").read_bytes(), b"smoke output")
            self.assertLess(gameshell.SMOKE.index("sha256sum"), gameshell.SMOKE.index("pacman -U"))
            for command in ("gameshell -V", "gameshell -h", "test -x", "cmp -s"):
                self.assertIn(command, gameshell.SMOKE)

    def test_recipe_declares_launcher_runtime_dependency(self):
        recipe = (ROOT / "arch/gameshell/PKGBUILD.in").read_text()
        dependencies = recipe.split("depends=(\n", 1)[1].split(")", 1)[0]
        self.assertIn("'diffutils'", dependencies)

    def test_root_inspection_is_rejected(self):
        with patch.object(gameshell.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(ValueError, "must not run as root"):
                gameshell.inspect(Path("candidate"), Path("reports"), "a" * 40)

    def test_candidate_admission_requires_successful_smoke_and_unchanged_bytes(self):
        for outcome in ("success", "failure", "mutation"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name in ("candidate", "evidence", "diagnostics", "build"):
                    (root / name).mkdir()
                filename = "gameshell-0.6.0-1-any.pkg.tar.zst"
                source = "a" * 40
                original = root / "build" / filename
                original.write_bytes(b"exact candidate")
                staged = root / "candidate" / filename
                checksum = gameshell.digest(original)
                env = root / "env"
                env.write_text("")

                def copy(user, path, destination, limit):
                    self.assertEqual((user, path, destination), ("builduser", original, staged))
                    destination.write_bytes(path.read_bytes())

                def smoke(path, digest, log):
                    self.assertEqual((path, digest), (staged, checksum))
                    self.assertEqual(path.stat().st_mode & 0o777, 0o444)
                    if outcome == "failure":
                        raise subprocess.CalledProcessError(1, ["docker"])
                    if outcome == "mutation":
                        path.chmod(0o644)
                        path.write_bytes(b"altered")

                with (
                    patch.object(gameshell, "ROOT", root),
                    patch.object(gameshell, "EVIDENCE", root / "evidence"),
                    patch.object(gameshell, "copy_as", side_effect=copy),
                    patch.object(gameshell, "run"),
                    patch.object(gameshell, "guard"),
                    patch.object(gameshell.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1, pw_gid=1)),
                    patch.object(gameshell.os, "chown"),
                    patch.object(gameshell, "inspect_and_collect") as inspect,
                    patch.object(gameshell, "smoke", side_effect=smoke),
                    patch.dict(os.environ, {"GITHUB_ENV": str(env)}),
                ):
                    if outcome == "success":
                        gameshell.validate(root / "build", filename, source)
                    else:
                        error = subprocess.CalledProcessError if outcome == "failure" else ValueError
                        with self.assertRaises(error):
                            gameshell.validate(root / "build", filename, source)
                inspect.assert_called_once()
                self.assertEqual(inspect.call_args.args[:2], ("gameshell", staged))
                self.assertEqual(inspect.call_args.kwargs["extra"], (source,))
                manifest = root / "evidence/package-SHA256SUMS"
                if outcome == "success":
                    self.assertEqual(manifest.read_text(), f"{checksum}  {filename}\n")
                    self.assertEqual(env.read_text(), f"PACKAGE_FILE={filename}\nPACKAGE_SHA256={checksum}\n")
                else:
                    self.assertFalse(manifest.exists())
                    self.assertEqual(env.read_text(), "")

    @unittest.skipUnless(os.environ.get("GAMESHELL_NATIVE_ISOLATION") == "1",
                         "requires explicitly enabled native Arch/Docker fixture")
    def test_native_install_side_effect_is_isolated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "install-marker"
            marker.write_text("outer fixture\n")
            hook = (
                "post_install() {\n"
                f"mkdir -p {shlex.quote(str(root))}\n"
                f"printf '%s\\n' 'inside only' > {shlex.quote(str(marker))}\n"
                "}\n"
            ).encode()
            starter = (
                "#!/bin/bash\nset -eu\n"
                f"test \"$(cat {shlex.quote(str(marker))})\" = 'inside only'\n"
                "case \"$1\" in -V|-h) exit 0;; *) exit 1;; esac\n"
            ).encode()
            metadata = (
                "pkgname = gameshell\npkgbase = gameshell\npkgver = 0.6.0-1\n"
                "pkgdesc = Native isolation fixture\nurl = https://example.invalid\n"
                "builddate = 1\npackager = Test Fixture\nsize = 1024\n"
                "arch = any\nlicense = GPL-3.0-only\ndepend = bash\ndepend = diffutils\n"
            ).encode()
            archive = archive_with([
                (".PKGINFO", tarfile.REGTYPE, 0o644, metadata),
                (".INSTALL", tarfile.REGTYPE, 0o644, hook),
                ("usr/bin/gameshell", tarfile.REGTYPE, 0o755,
                 (ROOT / "arch/gameshell/gameshell-launcher").read_bytes()),
                ("usr/share/gameshell/gameshell.sh", tarfile.REGTYPE, 0o755, starter),
            ])
            candidate = root / "gameshell-0.6.0-1-any.pkg.tar.zst"
            subprocess.run(["zstd", "-q", "-o", candidate], input=archive.read(), check=True)
            try:
                gameshell.smoke(candidate, gameshell.digest(candidate), root / "smoke.log")
            except Exception:
                if (root / "smoke.log").exists():
                    print((root / "smoke.log").read_text(errors="replace"), file=sys.stderr)
                raise
            self.assertEqual(marker.read_text(), "outer fixture\n")


if __name__ == "__main__":
    unittest.main()
