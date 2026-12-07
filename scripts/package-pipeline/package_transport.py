#!/usr/bin/env python3
"""Bounded direct-file transport for validated package outputs.

Transport does not interpret package archives, authorize publication,
or replace restricted package inspection.
"""

import hashlib
import json
import os
import re
import shutil
import stat
from contextlib import nullcontext
from pathlib import Path

from candidate_archive import (
    MAX_COMPRESSED_BYTES,
    MAX_CHECKSUM_MANIFEST_BYTES,
    parse_checksum_manifest,
    validate_identity_values,
)
from package_release_contract import (
    output_contract,
    validate_output_names,
)

MAX_PACKAGES = 6
MAX_MANIFEST_BYTES = 16384
CHUNK_BYTES = 1024 * 1024


class TransportError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise TransportError(message)


def positive_identity(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[1-9][0-9]{0,19}", value),
        "Invalid run or attempt identity",
    )
    return value


def transport_prefix(family, run, attempt):
    output_contract(family)
    return (
        f"transport-{family}-"
        f"{positive_identity(run)}-"
        f"{positive_identity(attempt)}"
    )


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


def directory(path):
    path = Path(path)
    info = path.lstat()

    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o022,
        f"Untrusted directory: {path}",
    )
    return path


def trusted_parent(path):
    """Require the parent of a newly-created directory to be trusted."""
    return directory(Path(path).parent)


def open_regular(path, maximum):
    fd = os.open(
        path,
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC,
    )

    try:
        info = os.fstat(fd)

        require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and not info.st_mode & 0o022,
            f"Untrusted regular file: {path}",
        )

        require(
            0 < info.st_size <= maximum,
            f"File size outside policy: {path}",
        )

        return fd, info
    except BaseException:
        os.close(fd)
        raise


def read_small(path, maximum):
    fd, before = open_regular(path, maximum)

    with os.fdopen(fd, "rb") as stream:
        data = stream.read(before.st_size + 1)

        require(
            len(data) == before.st_size
            and identity(before)
            == identity(os.fstat(stream.fileno())),
            "File changed while reading",
        )

    return data


def write_new(path, data):
    descriptor = os.open(
        path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
        0o600,
    )

    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)


def transfer(source, destination, expected, size=None):
    fd, before = open_regular(
        source,
        MAX_COMPRESSED_BYTES,
    )

    require_digest = re.fullmatch(
        r"[0-9a-f]{64}", expected
    )

    if not require_digest:
        os.close(fd)
        raise TransportError("Invalid package digest")

    digest = hashlib.sha256()
    count = 0

    with os.fdopen(fd, "rb") as incoming:
        require(
            size is None or size == before.st_size,
            "Package size mismatch",
        )

        output = nullcontext()
        if destination is not None:
            descriptor = os.open(
                destination,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW
                | os.O_CLOEXEC,
                0o600,
            )
            output = os.fdopen(descriptor, "wb")

        with output as outgoing:
            while block := incoming.read(CHUNK_BYTES):
                count += len(block)

                require(
                    count <= before.st_size,
                    "Package grew during transfer",
                )

                digest.update(block)
                if outgoing is not None:
                    outgoing.write(block)

            require(
                count == before.st_size
                and identity(before)
                == identity(os.fstat(incoming.fileno())),
                "Package changed during transfer",
            )

            require(
                digest.hexdigest() == expected,
                "Package checksum mismatch",
            )

    return count


def canonical_inventory(family, version, filenames):
    contract = output_contract(family)

    allowed = {
        validate_identity_values(
            name,
            version,
            contract.architecture,
        ): name
        for name in contract.required + contract.optional
    }

    require(
        1 <= len(filenames) <= MAX_PACKAGES,
        "Package count outside policy",
    )

    require(
        len(filenames) == len(set(filenames)),
        "Duplicate package filename",
    )

    require(
        set(filenames) <= allowed.keys(),
        "Unexpected package filename",
    )

    validate_output_names(
        family,
        [allowed[name] for name in filenames],
    )

    return allowed


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value

    return result


def exact_keys(value, keys):
    require(
        type(value) is dict
        and set(value) == set(keys),
        "Unexpected manifest schema",
    )


def encode_manifest(manifest):
    data = (
        json.dumps(
            manifest,
            sort_keys=True,
            ensure_ascii=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")

    require(
        0 < len(data) <= MAX_MANIFEST_BYTES,
        "Manifest size outside policy",
    )
    return data


def parse_manifest(data, family, version, run, attempt):
    require(
        0 < len(data) <= MAX_MANIFEST_BYTES,
        "Manifest size outside policy",
    )

    try:
        manifest = json.loads(
            data.decode("ascii", errors="strict"),
            object_pairs_hook=unique_object,
        )
    except (
        UnicodeError,
        ValueError,
        RecursionError,
    ) as error:
        raise TransportError(
            "Invalid transport manifest"
        ) from error

    exact_keys(
        manifest,
        (
            "schema",
            "family",
            "version",
            "run",
            "attempt",
            "files",
        ),
    )

    require(
        type(manifest["schema"]) is int
        and manifest["schema"] == 1,
        "Unsupported manifest schema",
    )

    require(
        (
            manifest["family"],
            manifest["version"],
            manifest["run"],
            manifest["attempt"],
        )
        == (family, version, run, attempt),
        "Manifest identity mismatch",
    )

    prefix = transport_prefix(family, run, attempt)
    records = manifest["files"]

    require(
        type(records) is list
        and 1 <= len(records) <= MAX_PACKAGES,
        "Invalid manifest file count",
    )

    filenames = []

    for slot, record in enumerate(records, 1):
        exact_keys(
            record,
            ("filename", "transport", "sha256", "size"),
        )

        require(
            isinstance(record["filename"], str),
            "Invalid manifest filename",
        )

        require(
            record["transport"]
            == f"{prefix}-{slot}.pkg.tar.zst",
            "Invalid transport filename",
        )

        require(
            isinstance(record["sha256"], str)
            and re.fullmatch(
                r"[0-9a-f]{64}", record["sha256"]
            ),
            "Invalid manifest digest",
        )

        require(
            type(record["size"]) is int
            and 0 < record["size"] <= MAX_COMPRESSED_BYTES,
            "Invalid manifest package size",
        )

        filenames.append(record["filename"])

    canonical_inventory(family, version, filenames)

    require(
        encode_manifest(manifest) == data,
        "Noncanonical manifest representation",
    )

    return manifest


def prepare(candidate, evidence, destination, *,
            family, version, run, attempt):
    candidate = directory(candidate)
    evidence = directory(evidence)
    destination = Path(destination)
    trusted_parent(destination)

    prefix = transport_prefix(family, run, attempt)

    checksums = parse_checksum_manifest(
        read_small(
            evidence / "package-SHA256SUMS",
            MAX_CHECKSUM_MANIFEST_BYTES,
        )
    )

    names_path = evidence / "package-names.txt"

    if names_path.exists() or names_path.is_symlink():
        names_data = read_small(
            names_path,
            MAX_CHECKSUM_MANIFEST_BYTES,
        )

        text = names_data.decode(
            "ascii",
            errors="strict",
        )

        require(
            text.endswith("\n"),
            "Package names lack final newline",
        )

        filenames = text[:-1].split("\n")
    else:
        require(
            len(checksums) == 1
            and len(output_contract(family).required) == 1
            and not output_contract(family).optional,
            "Missing explicit package ordering",
        )

        filenames = list(checksums)

    canonical_inventory(family, version, filenames)

    require(
        set(filenames) == set(checksums),
        "Package names and checksums differ",
    )

    require(
        {entry.name for entry in candidate.iterdir()}
        == set(filenames),
        "Unexpected candidate directory inventory",
    )

    manifest = {
        "schema": 1,
        "family": family,
        "version": version,
        "run": run,
        "attempt": attempt,
        "files": [],
    }

    destination.mkdir(mode=0o700)

    try:
        for slot, filename in enumerate(filenames, 1):
            transport = f"{prefix}-{slot}.pkg.tar.zst"

            size = transfer(
                candidate / filename,
                destination / transport,
                checksums[filename],
            )

            manifest["files"].append({
                "filename": filename,
                "transport": transport,
                "sha256": checksums[filename],
                "size": size,
            })

        data = encode_manifest(manifest)

        parse_manifest(
            data, family, version, run, attempt
        )

        write_new(
            destination / f"{prefix}-manifest.json",
            data,
        )

        return {
            "manifest": manifest,
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    except BaseException:
        shutil.rmtree(destination)
        raise


def load_verified_manifest(source, *, family, version, run, attempt,
                           manifest_sha256):
    source = directory(source)
    prefix = transport_prefix(family, run, attempt)
    manifest_name = f"{prefix}-manifest.json"

    require(
        isinstance(manifest_sha256, str)
        and re.fullmatch(
            r"[0-9a-f]{64}", manifest_sha256
        ),
        "Invalid expected manifest digest",
    )

    data = read_small(
        source / manifest_name,
        MAX_MANIFEST_BYTES,
    )

    require(
        hashlib.sha256(data).hexdigest()
        == manifest_sha256,
        "Transport manifest checksum mismatch",
    )

    return parse_manifest(data, family, version, run, attempt)


def receive(source, destination, *,
            family, version, run, attempt,
            manifest_sha256):
    source = directory(source)
    destination = Path(destination)
    trusted_parent(destination)
    manifest = load_verified_manifest(
        source, family=family, version=version, run=run, attempt=attempt,
        manifest_sha256=manifest_sha256,
    )
    manifest_name = f"{transport_prefix(family, run, attempt)}-manifest.json"
    records = manifest["files"]

    require(
        {entry.name for entry in source.iterdir()}
        == (
            {manifest_name}
            | {record["transport"] for record in records}
        ),
        "Unexpected received artifact inventory",
    )

    destination.mkdir(mode=0o700)

    try:
        candidate = destination / "candidate"
        evidence = destination / "evidence"

        candidate.mkdir(mode=0o700)
        evidence.mkdir(mode=0o700)

        for record in records:
            transfer(
                source / record["transport"],
                candidate / record["filename"],
                record["sha256"],
                record["size"],
            )

        names = "".join(
            record["filename"] + "\n"
            for record in records
        ).encode("ascii")

        checksums = "".join(
            f'{record["sha256"]}  '
            f'{record["filename"]}\n'
            for record in sorted(
                records,
                key=lambda item: item["filename"],
            )
        ).encode("ascii")

        parse_checksum_manifest(checksums)

        write_new(
            evidence / "package-names.txt",
            names,
        )

        write_new(
            evidence / "package-SHA256SUMS",
            checksums,
        )

        return manifest
    except BaseException:
        shutil.rmtree(destination)
        raise


def bind_artifacts(count, package_ids, manifest_id):
    """Bind exactly the occupied upload slots and manifest.

    Unused package slots must have empty upload outputs.
    """
    require(
        type(count) is int
        and 1 <= count <= MAX_PACKAGES,
        "Invalid artifact package count",
    )

    require(
        isinstance(package_ids, (tuple, list))
        and len(package_ids) == MAX_PACKAGES,
        "Invalid artifact slot inventory",
    )

    selected = []

    for slot, value in enumerate(package_ids, 1):
        if slot <= count:
            selected.append(positive_identity(value))
        else:
            require(
                value == "",
                "Unexpected artifact in unused slot",
            )

    selected.append(positive_identity(manifest_id))

    require(
        len(selected) == len(set(selected)),
        "Duplicate artifact identity",
    )

    return ",".join(selected)


def verify_artifact_ids(value, count):
    require(
        type(count) is int
        and 1 <= count <= MAX_PACKAGES,
        "Invalid artifact package count",
    )

    require(
        isinstance(value, str)
        and len(value) <= 147,
        "Invalid artifact identity list",
    )

    identities = value.split(",")

    require(
        len(identities) == count + 1,
        "Artifact identity count mismatch",
    )

    for item in identities:
        positive_identity(item)

    require(
        len(set(identities)) == len(identities),
        "Duplicate artifact identity",
    )

    return identities


def emit_outputs(values):
    """Append only bounded single-line workflow outputs."""
    destination = os.environ.get("GITHUB_OUTPUT")

    require(
        bool(destination),
        "Missing GitHub Actions output destination",
    )

    records = []

    for key, value in values.items():
        require(
            isinstance(key, str)
            and re.fullmatch(
                r"[a-z][a-z0-9_]*", key
            ),
            "Invalid workflow output name",
        )

        require(
            isinstance(value, str)
            and 0 < len(value) <= 512
            and all(
                32 <= ord(char) <= 126
                for char in value
            ),
            "Invalid workflow output value",
        )

        records.append(f"{key}={value}\n")

    with open(
        destination,
        "a",
        encoding="ascii",
    ) as stream:
        stream.write("".join(records))


def main():
    import argparse

    os.umask(0o077)

    parser = argparse.ArgumentParser(
        description=__doc__,
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    prepare_parser = commands.add_parser("prepare")
    receive_parser = commands.add_parser("receive")
    bind_parser = commands.add_parser("bind")

    for command in (prepare_parser, receive_parser):
        command.add_argument(
            "--family", required=True
        )
        command.add_argument(
            "--version", required=True
        )
        command.add_argument(
            "--run", required=True
        )
        command.add_argument(
            "--attempt", required=True
        )
        command.add_argument(
            "--destination",
            required=True,
            type=Path,
        )

    prepare_parser.add_argument(
        "--candidate",
        required=True,
        type=Path,
    )

    prepare_parser.add_argument(
        "--evidence",
        required=True,
        type=Path,
    )

    receive_parser.add_argument(
        "--source",
        required=True,
        type=Path,
    )

    receive_parser.add_argument(
        "--manifest-sha256",
        required=True,
    )

    receive_parser.add_argument(
        "--artifact-ids",
        required=True,
    )

    receive_parser.add_argument(
        "--count",
        required=True,
        type=int,
    )

    bind_parser.add_argument(
        "--count",
        required=True,
        type=int,
    )

    bind_parser.add_argument(
        "--manifest-id",
        required=True,
    )

    for slot in range(1, MAX_PACKAGES + 1):
        bind_parser.add_argument(
            f"--slot-{slot}",
            default="",
        )

    args = parser.parse_args()

    if args.command == "bind":
        identities = bind_artifacts(
            args.count,
            [
                getattr(args, f"slot_{slot}")
                for slot in range(
                    1, MAX_PACKAGES + 1
                )
            ],
            args.manifest_id,
        )

        emit_outputs({
            "artifact_ids": identities,
        })

        print("PASS: Exact upload identities bound.")
        return

    arguments = {
        "family": args.family,
        "version": args.version,
        "run": args.run,
        "attempt": args.attempt,
    }

    if args.command == "prepare":
        receipt = prepare(
            args.candidate,
            args.evidence,
            args.destination,
            **arguments,
        )

        records = receipt["manifest"]["files"]

        emit_outputs({
            "prefix": transport_prefix(
                args.family,
                args.run,
                args.attempt,
            ),
            "count": str(len(records)),
            "manifest_sha256": receipt["sha256"],
            "producer_attempt": args.attempt,
        })

        print(
            f"PASS: {len(records)} direct "
            "package artifacts prepared."
        )
        return

    verify_artifact_ids(
        args.artifact_ids,
        args.count,
    )

    source = directory(args.source)

    prefix = transport_prefix(
        args.family,
        args.run,
        args.attempt,
    )

    data = read_small(
        source / f"{prefix}-manifest.json",
        MAX_MANIFEST_BYTES,
    )

    require(
        hashlib.sha256(data).hexdigest()
        == args.manifest_sha256,
        "Transport manifest checksum mismatch",
    )

    manifest = parse_manifest(
        data,
        args.family,
        args.version,
        args.run,
        args.attempt,
    )

    require(
        len(manifest["files"]) == args.count,
        "Manifest and artifact counts differ",
    )

    receive(
        source,
        args.destination,
        manifest_sha256=args.manifest_sha256,
        **arguments,
    )

    print(
        f"PASS: {args.count} direct "
        "package artifacts reconstructed."
    )


if __name__ == "__main__":
    main()
