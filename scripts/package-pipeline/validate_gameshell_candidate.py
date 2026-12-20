"""Inspect the exact staged GameShell package and isolate actual installation."""

import hashlib
import os
import pwd
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from review_arch_image import current_image
from validation_archive import PACKAGE_LIMIT
from validate_noctalia_candidate import (
    ROOT, SCRIPTS, INPUTS, EVIDENCE, copy_as, guard, inspect_and_collect,
    run, write_report,
)

REPORTS = {
    "PKGINFO", "package-info.txt", "package-files.txt",
    "namcap-PKGBUILD.txt", "namcap-package.txt",
}

SMOKE = r"""
package="/tmp/$1"
cat > "$package"
printf '%s  %s\n' "$2" "$package" | sha256sum --strict -c -
pacman -U --noconfirm "$package"
install -d -m700 -o builduser -g builduser /home/builduser/.local/share
runuser -u builduser -- env -i HOME=/home/builduser PATH=/usr/bin:/bin \
  XDG_DATA_HOME=/home/builduser/.local/share bash -euc '
    gameshell -V
    gameshell -h >/dev/null
    test -x "$XDG_DATA_HOME/gameshell/gameshell.sh"
    cmp -s /usr/share/gameshell/gameshell.sh "$XDG_DATA_HOME/gameshell/gameshell.sh"
  '
"""


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inspect(package, work, source):
    if os.geteuid() == 0:
        raise ValueError("Package inspection must not run as root")
    write_report(work / "package-info.txt", ["pacman", "-Qip", package])
    listing = subprocess.check_output(["bsdtar", "-tf", package], text=True)
    files = [line.removeprefix("./") for line in listing.splitlines()]
    (work / "package-files.txt").write_text("\n".join(files) + "\n")
    write_report(work / "PKGINFO", ["bsdtar", "-xOf", package, ".PKGINFO"])
    required = {
        "usr/bin/gameshell", "usr/share/gameshell/gameshell.sh",
        f"usr/share/gameshell/source/GameShell-{source}.tar.gz",
        "usr/share/licenses/gameshell/LICENSE",
        "usr/share/doc/gameshell/README.packaging.md",
    }
    missing = required - set(files)
    if missing:
        raise ValueError(f"Missing GameShell package files: {sorted(missing)}")
    metadata = set((work / "PKGINFO").read_text().splitlines())
    if not {"pkgname = gameshell", "arch = any", "license = GPL-3.0-only"} <= metadata:
        raise ValueError("Unexpected GameShell package metadata")
    run([
        "python3", "-I", SCRIPTS / "validate_noctalia_namcap.py",
        "--run", INPUTS / "PKGBUILD", package,
        work / "namcap-PKGBUILD.txt", work / "namcap-package.txt",
    ])


def smoke(candidate, expected_digest, log):
    # Build a trusted dependency-only image from the reviewed Arch reference.
    # Dockerfile is stdin; no checkout or candidate is sent as build context.
    dockerfile = (
        f"FROM {current_image(ROOT)}\n"
        "RUN pacman -Syu --noconfirm --needed bash gawk gettext diffutils && useradd -m builduser\n"
    )
    with log.open("xb") as output:
        image = run(
            ["docker", "build", "--load", "--quiet", "-"],
            input=dockerfile.encode(), stdout=subprocess.PIPE, stderr=output, timeout=600,
        ).stdout.decode().strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ValueError("Docker did not return an immutable local image ID")
        # Only the staged bytes enter the container. No mounts, credentials,
        # workflow files, Docker socket, or network access are provided.
        with candidate.open("rb") as package:
            run([
                "docker", "run", "--rm", "-i", "--pull=never", "--network=none",
                "--security-opt=no-new-privileges", "--entrypoint", "/bin/bash",
                image, "-euc", SMOKE, "_", candidate.name, expected_digest,
            ], stdin=package, stdout=output, stderr=subprocess.STDOUT, timeout=180)


def validate(build, filename, source):
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("Invalid GameShell source commit")
    if not re.fullmatch(r"gameshell-[0-9A-Za-z.]+-[1-9][0-9]*-any\.pkg\.tar\.zst", filename):
        raise ValueError("Invalid GameShell candidate filename")
    candidate = ROOT / "candidate" / filename
    copy_as("builduser", build / filename, candidate, PACKAGE_LIMIT)
    candidate.chmod(0o444)
    before = digest(candidate)
    run(["useradd", "-m", "inspectuser"])
    guard("inspectuser")
    account = pwd.getpwnam("inspectuser")
    with tempfile.TemporaryDirectory(prefix="gameshell-inspection-", dir="/tmp") as directory:
        parent = Path(directory)
        parent.chmod(0o711)
        work = parent / "inspection"
        work.mkdir(mode=0o700)
        os.chown(work, account.pw_uid, account.pw_gid)
        inspect_and_collect(
            "gameshell", candidate, work, driver=__file__, reports=REPORTS, extra=(source,),
        )
    smoke(candidate, before, ROOT / "diagnostics/smoke-test.log")
    if digest(candidate) != before:
        raise ValueError("Staged candidate changed during validation")
    (EVIDENCE / "package-SHA256SUMS").write_text(f"{before}  {filename}\n")
    with open(os.environ["GITHUB_ENV"], "a") as output:
        output.write(f"PACKAGE_FILE={filename}\nPACKAGE_SHA256={before}\n")


if __name__ == "__main__":
    mode, *args = sys.argv[1:]
    if mode == "inspect":
        family, package, work, source = args
        if family != "gameshell":
            raise ValueError("Unexpected GameShell family")
        inspect(Path(package), Path(work), source)
    elif mode == "validate":
        build, filename, source = args
        validate(Path(build).absolute(), filename, source)
    else:
        raise ValueError("Unknown GameShell validation mode")
