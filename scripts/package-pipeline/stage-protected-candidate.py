#!/usr/bin/env python3
"""Stage exact builder outputs using the existing protected intake."""

import argparse
from contextlib import redirect_stdout
import importlib.util
import os
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / (name + ".py")
    )

    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load trusted helper")

    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)

    return module


def stage(*, family, version, builder, source_dir,
          candidate_dir, checksums, filenames):
    intake = load("candidate_intake")
    registry = load("package_release_contract")
    receiver = load("candidate_member_receiver")
    archive = load("candidate_archive")

    receiver.require_root()

    contract = registry.output_contract(family)

    archive.validate_identity_values(
        contract.required[0], version, contract.architecture
    )

    if not filenames or len(filenames) != len(set(filenames)):
        raise ValueError("Missing or duplicate package filenames")

    allowed = {
        f"{name}-{version}-{contract.architecture}.pkg.tar.zst": name
        for name in contract.required + contract.optional
    }

    if not set(filenames) <= set(allowed):
        raise ValueError("Unexpected package filename")

    registry.validate_output_names(
        family,
        [allowed[name] for name in filenames],
    )

    source_dir = receiver.validate_absolute_path(source_dir)
    candidate_dir = receiver.validate_absolute_path(candidate_dir)
    checksums = receiver.validate_absolute_path(checksums)

    destination = receiver.open_protected_directory(candidate_dir)

    try:
        if os.listdir(destination):
            raise ValueError("Candidate directory must be empty")
    finally:
        os.close(destination)

    manifest = Path(checksums)

    parent = receiver.open_protected_directory(
        str(manifest.parent)
    )
    os.close(parent)

    if os.path.lexists(manifest):
        raise ValueError("Checksum manifest already exists")

    # Stage each exact expected filename. The intake helper
    # reads builder-controlled bytes under the builder UID.
    for filename in sorted(filenames):
        with redirect_stdout(sys.stderr):
            intake.stage_candidate(
                builder,
                str(Path(source_dir) / filename),
                candidate_dir,
            )

    destination = receiver.open_protected_directory(candidate_dir)

    try:
        if set(os.listdir(destination)) != set(filenames):
            raise ValueError("Staged candidate inventory mismatch")
    finally:
        os.close(destination)

    records = []

    for filename in sorted(filenames):
        package = Path(candidate_dir) / filename

        before = receiver.protected_file_identity(str(package))

        digest, size = intake.hash_file(package)

        after = receiver.protected_file_identity(str(package))

        if before != after or size <= 0:
            raise ValueError("Protected candidate identity changed")

        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("Invalid protected candidate digest")

        records.append(f"{digest}  {filename}\n")

    fd = os.open(
        manifest,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW,
        0o600,
    )

    with os.fdopen(fd, "w", encoding="ascii") as output:
        output.write("".join(records))
        output.flush()
        os.fsync(output.fileno())
        os.fchmod(output.fileno(), 0o644)

    expected = archive.read_checksum_manifest(str(manifest))

    if set(expected) != set(filenames):
        raise ValueError("Protected checksum inventory mismatch")

    archive.expected_batch_names(
        contract, version, expected
    )

    print("PASS: Protected package family staged.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    for name in (
        "family", "version", "builder",
        "source-dir", "candidate-dir", "checksums",
    ):
        parser.add_argument("--" + name, required=True)

    parser.add_argument(
        "--filename",
        dest="filenames",
        action="append",
        required=True,
    )

    try:
        stage(**vars(parser.parse_args()))
    except Exception as error:
        print(
            f"FAIL: Protected staging: {error}",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
