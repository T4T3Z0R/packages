"""Read build output without elevated privileges or arbitrary extraction."""

import argparse
import os
import shutil
import stat
import sys
import tarfile
from pathlib import Path

PACKAGE_LIMIT = 2 * 1024**3 - 1


def copy_regular(path, output, limit=PACKAGE_LIMIT):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Build output is not a regular file")
        if not 0 <= info.st_size <= limit:
            raise ValueError("Build output exceeds permitted size")

        remaining = info.st_size
        while remaining:
            block = source.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError("Build output changed during transfer")
            output.write(block)
            remaining -= len(block)

        if source.read(1):
            raise ValueError("Build output grew during transfer")


def extract_required(stream, destination, required, executable=()):
    """Materialize only explicitly required regular archive members."""
    destination = Path(destination)
    required = set(required)
    executable = set(executable)
    found = set()

    if not executable <= required:
        raise ValueError("Invalid executable member contract")

    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            name = member.name.removeprefix("./")

            if name not in required:
                continue

            if name in found:
                raise ValueError(f"Duplicate required member: {name}")

            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                raise ValueError(f"Nonregular required member: {name}")

            if member.issparse():
                raise ValueError(f"Sparse required member: {name}")

            if name in executable:
                if member.mode != 0o755:
                    raise ValueError(
                        f"Unexpected executable mode: {name}: {member.mode:o}"
                    )

                if member.uid != 0 or member.gid != 0:
                    raise ValueError(f"Unexpected executable ownership: {name}")

            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)

            source = archive.extractfile(member)
            if source is None:
                raise ValueError(f"Cannot read required member: {name}")

            with source, target.open("xb") as output:
                shutil.copyfileobj(source, output)

            if target.stat().st_size != member.size:
                raise ValueError(f"Incomplete required member: {name}")

            found.add(name)

    missing = required - found
    if missing:
        raise ValueError(f"Missing required members: {sorted(missing)}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument("--limit", type=int, default=PACKAGE_LIMIT)
    args = parser.parse_args()
    copy_regular(args.path, sys.stdout.buffer, args.limit)


if __name__ == "__main__":
    main()
