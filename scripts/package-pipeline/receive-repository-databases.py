"""Recover opaque repository database bytes from a restricted writer."""

import os
import re
import stat
import sys

from pathlib import Path


MAX_DATABASE_BYTES = 512 * 1024 * 1024
CHUNK = 1024 * 1024


def identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def receive(directory, destination, repository, writer_uid):
    if os.geteuid() != 0 or writer_uid <= 0:
        raise ValueError("Invalid database receiver identity")

    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", repository) is None:
        raise ValueError("Invalid repository name")

    if not directory.is_absolute() or not destination.is_absolute():
        raise ValueError("Absolute paths required")

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    source_fd = os.open(directory, flags)

    created = []

    try:
        info = os.fstat(source_fd)

        if info.st_uid != writer_uid:
            raise ValueError("Unexpected database writer directory owner")

        destination_fd = os.open(destination, flags)

        try:
            protected = os.fstat(destination_fd)

            if (
                protected.st_uid != 0
                or stat.S_IMODE(protected.st_mode) != 0o700
            ):
                raise ValueError("Unprotected repository destination")

            for suffix in ("db", "files"):
                source_name = f"{repository}.{suffix}.tar.zst"
                target_name = f"{repository}.{suffix}"

                path_fd = os.open(
                    source_name,
                    os.O_PATH | os.O_NOFOLLOW,
                    dir_fd=source_fd,
                )

                try:
                    pinned = os.fstat(path_fd)

                    if (
                        not stat.S_ISREG(pinned.st_mode)
                        or pinned.st_uid != writer_uid
                        or pinned.st_nlink != 1
                        or not 0 < pinned.st_size <= MAX_DATABASE_BYTES
                    ):
                        raise ValueError("Invalid database output inode")

                    file_fd = os.open(
                        f"/proc/self/fd/{path_fd}",
                        os.O_RDONLY | os.O_NONBLOCK,
                    )
                finally:
                    os.close(path_fd)

                with os.fdopen(file_fd, "rb") as source:
                    before = os.fstat(source.fileno())

                    if identity(before) != identity(pinned):
                        raise ValueError("Database inode changed")

                    if (
                        not stat.S_ISREG(before.st_mode)
                        or before.st_uid != writer_uid
                        or before.st_nlink != 1
                        or not 0 < before.st_size <= MAX_DATABASE_BYTES
                    ):
                        raise ValueError("Invalid database output file")

                    output_fd = os.open(
                        target_name,
                        os.O_WRONLY | os.O_CREAT
                        | os.O_EXCL | os.O_NOFOLLOW,
                        0o600,
                        dir_fd=destination_fd,
                    )

                    created.append(target_name)

                    with os.fdopen(output_fd, "wb") as output:
                        total = 0

                        while True:
                            block = source.read(CHUNK)
                            if not block:
                                break

                            total += len(block)

                            if total > before.st_size:
                                raise ValueError(
                                    "Database grew during transfer"
                                )

                            output.write(block)

                        output.flush()
                        os.fsync(output.fileno())

                    after = os.fstat(source.fileno())

                    current = os.stat(
                        source_name,
                        dir_fd=source_fd,
                        follow_symlinks=False,
                    )

                    if (
                        total != before.st_size
                        or identity(before) != identity(after)
                        or identity(before) != identity(current)
                    ):
                        raise ValueError(
                            "Database identity changed during transfer"
                        )

        except BaseException:
            for name in created:
                os.unlink(name, dir_fd=destination_fd)
            raise

        finally:
            os.close(destination_fd)

    finally:
        os.close(source_fd)


def main():
    if len(sys.argv) != 5:
        raise SystemExit("Invalid database receiver arguments")

    try:
        receive(
            Path(sys.argv[1]),
            Path(sys.argv[2]),
            sys.argv[3],
            int(sys.argv[4]),
        )
    except (OSError, ValueError) as error:
        raise SystemExit(f"Database recovery failed: {error}")

    print("PASS: Repository database bytes recovered")


if __name__ == "__main__":
    main()
