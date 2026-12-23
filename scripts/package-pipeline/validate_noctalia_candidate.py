"""Isolated inspection of the exact staged Noctalia candidate."""

import argparse
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validation_archive import extract_required

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts/package-pipeline"
CUSTOM = "noctalia-custom"
GREETER = "noctalia-greeter-t4t3z0r"
INPUTS = ROOT / "validation-input"
EVIDENCE = ROOT / "evidence"

LICENSE_DIR = "usr/share/licenses/noctalia-custom"

NOTICES = {
    "LICENSE": f"{LICENSE_DIR}/LICENSE",
    "third_party/fzy/LICENSE": f"{LICENSE_DIR}/fzy-LICENSE",
    "third_party/luau/LICENSE.txt": f"{LICENSE_DIR}/Luau-LICENSE",
    "third_party/luau/lua_LICENSE.txt": f"{LICENSE_DIR}/Lua-LICENSE",
    "third_party/material_color_utilities/LICENSE":
        f"{LICENSE_DIR}/Material-Color-Utilities-LICENSE",
    "lib/third_party/wuffs/LICENSE-APACHE":
        f"{LICENSE_DIR}/Wuffs-LICENSE-APACHE",
    "lib/third_party/wuffs/LICENSE-MIT":
        f"{LICENSE_DIR}/Wuffs-LICENSE-MIT",
    "lib/assets/fonts/tabler-icons-license.txt":
        f"{LICENSE_DIR}/Tabler-Icons-LICENSE",
    "CREDITS.md": "usr/share/doc/noctalia-custom/CREDITS.md",
}

HELPER = "usr/libexec/noctalia/noctalia-pam-helper"

GREETER_REQUIRED = {
    "usr/bin/noctalia-greeter",
    "usr/bin/noctalia-greeter-compositor",
    "usr/bin/noctalia-greeter-session",
    "usr/bin/noctalia-greeter-apply-appearance",
    "usr/bin/noctalia-greeter-print-greetd-config",
    "usr/share/noctalia-greeter/setup_greeter_system.sh",
    "usr/share/polkit-1/actions/org.noctalia.greeter.apply-appearance.policy",
    f"usr/share/licenses/{GREETER}/LICENSE",
    "usr/lib/tmpfiles.d/noctalia-greeter.conf",
}

GREETER_ELFS = {
    "usr/bin/noctalia-greeter",
    "usr/bin/noctalia-greeter-compositor",
    "usr/bin/noctalia-greeter-apply-appearance",
}


def reports_for(family):
    reports = {
        "PKGINFO",
        "package-info.txt",
        "package-files.txt",
        "pacman-package-files.txt",
        "ldd.txt",
        "namcap-PKGBUILD.txt",
        "namcap-package.txt",
    }

    if family == CUSTOM:
        reports.add("noctalia-file.txt")

    return reports


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def as_user(user, *args, **kwargs):
    return run(
        [
            "runuser", "-u", user, "--",
            "env", "-i",
            f"HOME={pwd.getpwnam(user).pw_dir}",
            "PATH=/usr/bin:/bin",
            "LANG=C.UTF-8",
            "setpriv", "--no-new-privs",
            *map(str, args),
        ],
        **kwargs,
    )


def root_directory(path):
    path.mkdir(exist_ok=True)
    info = path.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise ValueError(f"Untrusted directory: {path}")


def prepare():
    """Create separate identities before any untrusted source execution."""
    if os.geteuid() != 0:
        raise ValueError("Trusted validation setup requires root")
    # Avoid the low UIDs/GIDs used by the runner on bind-mounted paths.
    # Occupied account names or IDs fail closed; never reuse an account.
    for user, number in (("builduser", "20001"), ("inspectuser", "20002")):
        run(["groupadd", "-g", number, user])
        run(["useradd", "-m", "-u", number, "-g", number, user])
    for user in ("builduser", "inspectuser"):
        guard(user)


def guard(user):
    if os.geteuid() != 0:
        raise ValueError("Trusted validation setup requires root")

    for path in (
        INPUTS,
        EVIDENCE,
        ROOT / "candidate",
        ROOT / "diagnostics",
    ):
        root_directory(path)

    account = pwd.getpwnam(user)
    workspace = ROOT.stat()
    print(f"Guard {user}: uid={account.pw_uid} gid={account.pw_gid}; "
          f"workspace uid={workspace.st_uid} gid={workspace.st_gid} "
          f"mode={stat.S_IMODE(workspace.st_mode):04o}", flush=True)

    paths = [
        ROOT.parent,
        ROOT,
        ROOT / ".git",
        ROOT / "scripts",
        ROOT / ".github",
        INPUTS,
        EVIDENCE,
        ROOT / "candidate",
        ROOT / "diagnostics",
        Path("/var/run/docker.sock"),
    ]

    for key in ("GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"):
        value = os.environ.get(key)
        if value:
            paths.extend((Path(value), Path(value).parent))

    for path in paths:
        as_user(user, "test", "!", "-w", path)


def copy_as(user, source, destination, limit):
    output = destination.open("xb")
    try:
        with output:
            as_user(
                user,
                "python3", "-I",
                SCRIPTS / "validation_archive.py",
                source, "--limit", str(limit),
                stdout=output,
            )
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def snapshot(family, build, source_sha):
    """Capture expected recipe and notice bytes before source execution."""
    root_directory(INPUTS)

    shutil.copyfile(build / "PKGBUILD", INPUTS / "PKGBUILD")
    (INPUTS / "PKGBUILD").chmod(0o444)

    if family == CUSTOM:
        if not re.fullmatch(r"[0-9a-f]{40}", source_sha):
            raise ValueError("Invalid Noctalia source commit")

        notices = {}
        for original, packaged in NOTICES.items():
            data = subprocess.check_output([
                "git", "-C", ROOT / "source/noctalia",
                "show", f"{source_sha}:{original}",
            ])
            notices[packaged] = hashlib.sha256(data).hexdigest()

        (INPUTS / "notice-hashes.json").write_text(
            json.dumps(notices, sort_keys=True) + "\n"
        )


def preflight(build):
    """Evaluate the rendered recipe only under the build account."""
    as_user("builduser", "bash", "-n", build / "PKGBUILD")

    report = EVIDENCE / "rendered-SRCINFO"

    with report.open("xb") as output:
        as_user(
            "builduser",
            "makepkg", "--printsrcinfo",
            cwd=build,
            stdout=output,
        )

    deps = sorted({
        match.group(1)
        for line in report.read_text().splitlines()
        if (match := re.fullmatch(
            r"\s*(?:depends|makedepends) = (\S+)", line
        ))
    })

    if not deps:
        raise ValueError("Missing declared dependencies")

    run(["pacman", "-T", "--", *deps])


def write_report(path, args):
    with path.open("wb") as output:
        run(args, stdout=output)


def elf_header(binary):
    """Inspect an x86-64 dynamically linked executable without loading it."""
    report = subprocess.check_output(["readelf", "-W", "-h", "-l", binary], text=True)
    for field, expected in (
        ("Class", r"ELF64"),
        ("Data", r"2's complement, little endian"),
        ("Machine", r"Advanced Micro Devices X86-64"),
        ("Type", r"(?:EXEC \(Executable file\)|DYN \(Position-Independent Executable file\))"),
    ):
        if not re.search(rf"^[ \t]*{field}:[ \t]+{expected}[ \t]*$", report, re.M):
            raise ValueError(f"Unexpected ELF {field}: {binary}")
    interpreters = re.findall(r"\[Requesting program interpreter: ([^\n\]]+)\]", report)
    if interpreters != ["/lib64/ld-linux-x86-64.so.2"]:
        raise ValueError(f"Unexpected ELF interpreter: {binary}")
    return report


def inspect(family, package, work):
    """All native archive and ELF inspection runs unprivileged."""
    if os.geteuid() == 0:
        raise ValueError("Package inspection must not run as root")

    package_root = work / "package-root"
    package_root.mkdir()

    write_report(
        work / "package-info.txt",
        ["pacman", "-Qip", package],
    )
    write_report(
        work / "pacman-package-files.txt",
        ["pacman", "-Qlp", package],
    )

    listing = subprocess.check_output(
        ["bsdtar", "-tf", package],
        text=True,
    )

    listing = "\n".join(
        line.removeprefix("./") for line in listing.splitlines()
    ) + "\n"

    (work / "package-files.txt").write_text(listing)

    write_report(
        work / "PKGINFO",
        ["bsdtar", "-xOf", package, ".PKGINFO"],
    )

    if family == CUSTOM:
        elfs = {"usr/bin/noctalia", HELPER}
        required = elfs | set(NOTICES.values())
        executable = elfs
        expected_license = "license = MIT AND Apache-2.0"

    elif family == GREETER:
        required = GREETER_REQUIRED
        elfs = GREETER_ELFS
        executable = GREETER_ELFS | {
            "usr/bin/noctalia-greeter-session",
            "usr/bin/noctalia-greeter-print-greetd-config",
        }
        expected_license = "license = MIT"

        if not any(
            line.startswith("usr/share/noctalia-greeter/assets/")
            for line in listing.splitlines()
        ):
            raise ValueError("Required greeter assets tree is missing")

    else:
        raise ValueError("Unsupported Noctalia family")

    metadata = (work / "PKGINFO").read_text().splitlines()

    if expected_license not in metadata:
        raise ValueError("Unexpected package license metadata")

    if f"pkgname = {family}" not in metadata:
        raise ValueError("Unexpected package identity")

    if "arch = x86_64" not in metadata:
        raise ValueError("Unexpected package architecture")

    # Decompress as the inspection account. Never restore archive
    # ownership, permissions, symlinks or arbitrary archive paths.
    with subprocess.Popen(
        ["zstd", "-dc", "--", package],
        stdout=subprocess.PIPE,
    ) as decompressor:
        try:
            extract_required(
                decompressor.stdout,
                package_root,
                required,
                executable,
            )

            while decompressor.stdout.read(1024 * 1024):
                pass

            if decompressor.wait() != 0:
                raise ValueError("Package decompression failed")

        finally:
            if decompressor.poll() is None:
                decompressor.kill()

    if family == CUSTOM:
        expected = json.loads(
            (INPUTS / "notice-hashes.json").read_text()
        )

        for name, digest in expected.items():
            actual = hashlib.sha256(
                (package_root / name).read_bytes()
            ).hexdigest()

            if actual != digest:
                raise ValueError(f"License or notice mismatch: {name}")

        write_report(
            work / "noctalia-file.txt",
            ["file", package_root / "usr/bin/noctalia"],
        )

    # Retain the existing evidence filename for compatibility.
    # lddtree examines ELF structures rather than loading binaries.
    with (work / "ldd.txt").open("w") as output:
        for name in sorted(elfs):
            binary = package_root / name

            output.write(f"=== {name} ===\n")
            output.write(elf_header(binary) + "\n")
            report = subprocess.check_output(
                ["lddtree", binary],
                text=True,
            )

            output.write(report + "\n")

            if (
                not report.strip()
                or re.search(
                    r"=>\s*None\b|not found",
                    report,
                    re.IGNORECASE,
                )
            ):
                raise ValueError(f"Unresolved ELF dependency: {name}")

    command = [
        "python3", "-I",
        SCRIPTS / "validate_noctalia_namcap.py",
    ]

    if family == CUSTOM:
        command.append("--allow-pam-helper")

    command.extend([
        "--run", INPUTS / "PKGBUILD", package,
        work / "namcap-PKGBUILD.txt",
        work / "namcap-package.txt",
    ])

    run(command)


def inspect_and_collect(family, candidate, work, *, driver=__file__, reports=None, extra=()):
    reports = reports_for(family) if reports is None else reports
    diagnostics = ROOT / "diagnostics"
    log = diagnostics / "validation.log"
    try:
        with log.open("wb") as output:
            as_user(
                "inspectuser",
                "python3", "-P", driver,
                "inspect", family, candidate, work, *extra,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
        for name in sorted(reports):
            copy_as("inspectuser", work / name, EVIDENCE / name, 1024 * 1024)
    except (OSError, subprocess.CalledProcessError):
        # Retain available reports separately when validation or collection fails.
        # Keep the original exception even when a report is missing or invalid.
        for name in sorted(reports):
            try:
                copy_as("inspectuser", work / name, diagnostics / name, 1024 * 1024)
            except (OSError, subprocess.CalledProcessError) as error:
                print(f"Could not retain diagnostic {name}: {error}", file=sys.stderr)
        raise


def validate(family, build, version):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+]*", version):
        raise ValueError("Invalid package version")

    recipe = (INPUTS / "PKGBUILD").read_text()
    matches = re.findall(r"^pkgrel=([1-9][0-9]*)$", recipe, re.M)

    if len(matches) != 1:
        raise ValueError("Unexpected package release declaration")

    filename = f"{family}-{version}-{matches[0]}-x86_64.pkg.tar.zst"
    candidate = ROOT / "candidate" / filename

    copy_as(
        "builduser",
        build / filename,
        candidate,
        2 * 1024**3 - 1,
    )

    candidate.chmod(0o444)

    def digest():
        with candidate.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    before = digest()

    guard("inspectuser")

    account = pwd.getpwnam("inspectuser")

    with tempfile.TemporaryDirectory(
        prefix="noctalia-inspection-", dir="/tmp"
    ) as directory:
        parent = Path(directory)
        parent.chmod(0o711)

        work = parent / "inspection"
        work.mkdir(mode=0o700)
        os.chown(work, account.pw_uid, account.pw_gid)

        inspect_and_collect(family, candidate, work)

    if digest() != before:
        raise ValueError("Staged candidate changed during inspection")

    (EVIDENCE / "package-SHA256SUMS").write_text(
        f"{before}  {filename}\n"
    )

    with open(os.environ["GITHUB_ENV"], "a") as output:
        output.write(f"PACKAGE_FILE={filename}\n")
        output.write(f"PACKAGE_SHA256={before}\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "mode",
        choices=("prepare", "guard", "snapshot", "preflight", "inspect", "validate"),
    )
    parser.add_argument("args", nargs="*")
    options = parser.parse_args()
    args = options.args

    if options.mode == "prepare":
        if args:
            parser.error("prepare takes no arguments")
        prepare()

    elif options.mode == "guard":
        guard(args[0])

    elif options.mode == "snapshot":
        snapshot(args[0], Path(args[1]).absolute(), args[2])

    elif options.mode == "preflight":
        preflight(Path(args[0]).absolute())

    elif options.mode == "inspect":
        inspect(args[0], Path(args[1]), Path(args[2]))

    elif options.mode == "validate":
        validate(args[0], Path(args[1]).absolute(), args[2])


if __name__ == "__main__":
    main()
