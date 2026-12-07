#!/usr/bin/env python3
"""Invoke the qualified protected package family validator.

Inputs must originate from trusted release selection and
protected candidate intake. This entry point has no signing,
publication, extraction or candidate execution authority.
"""

import argparse
import importlib.util
import json
import os
import pwd
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def load(name):
    """Load trusted adjacent infrastructure under isolated Python."""
    spec = importlib.util.spec_from_file_location(
        name, ROOT / (name + ".py")
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load trusted helper")

    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def validate(*, family, version, candidate_dir, checksums,
             workspace):
    receiver = load("candidate_member_receiver")
    archive = load("candidate_archive")
    linkage = load("candidate_linkage")
    registry = load("package_release_contract")

    receiver.require_root()

    account = pwd.getpwnam("nobody")

    receiver.validate_inspection_account(
        account.pw_uid,
        account.pw_gid,
    )

    contract = registry.output_contract(family)

    candidate_dir = receiver.validate_absolute_path(candidate_dir)
    checksums = receiver.validate_absolute_path(checksums)
    workspace = receiver.validate_absolute_path(workspace)

    manifest_identity = receiver.protected_file_identity(
        checksums
    )

    expected_checksums = archive.read_checksum_manifest(
        checksums
    )

    if receiver.protected_file_identity(
        checksums
    ) != manifest_identity:
        raise ValueError("Protected checksum manifest changed")

    expected_names = archive.expected_batch_names(
        contract,
        version,
        expected_checksums,
    )

    directory = receiver.open_protected_directory(
        candidate_dir
    )

    try:
        if set(os.listdir(directory)) != set(expected_names):
            raise ValueError(
                "Protected candidate directory inventory mismatch"
            )
    finally:
        os.close(directory)

    packages = {
        filename: str(Path(candidate_dir) / filename)
        for filename in expected_names
    }

    result = receiver.validate_combined_family(
        uid=account.pw_uid,
        gid=account.pw_gid,
        archive_helper=str(ROOT / "candidate_archive.py"),
        linkage_helper=str(ROOT / "candidate_linkage.py"),
        family=family,
        version=version,
        architecture=contract.architecture,
        checksums=checksums,
        packages=packages,
        expected_names=expected_names,
        expected_checksums=expected_checksums,
        workspace=workspace,
        request_builder=linkage.build_family_linkage_requests,
        evidence_binder=linkage.bind_family_linkage_members,
        manifest_reader=archive.read_checksum_manifest,
        receipt_validator=linkage.validate_linkage_receipt,
    )

    if receiver.protected_file_identity(
        checksums
    ) != manifest_identity:
        raise ValueError("Protected checksum manifest changed")

    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("--family", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--candidate-dir", required=True)
    parser.add_argument("--checksums", required=True)
    parser.add_argument("--workspace", required=True)

    args = parser.parse_args()

    try:
        result = validate(**vars(args))
    except Exception as error:
        print(
            f"FAIL: Protected candidate validation: {error}",
            file=sys.stderr,
        )
        return 1

    print(json.dumps(
        result,
        sort_keys=True,
        allow_nan=False,
    ))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
