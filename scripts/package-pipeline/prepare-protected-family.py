#!/usr/bin/env python3
"""Prepare and validate protected package outputs in native CI."""

import argparse
import importlib.util
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def load(filename):
    path = ROOT / filename

    spec = importlib.util.spec_from_file_location(
        path.stem.replace("-", "_"), path
    )

    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load trusted helper")

    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    return module


def prepare(*, family, version, builder, source_dir,
            candidate_dir, checksums, workspace):
    receiver = load("candidate_member_receiver.py")
    registry = load("package_release_contract.py")
    archive = load("candidate_archive.py")

    receiver.require_root()

    account = pwd.getpwnam(builder)
    inspector = pwd.getpwnam("nobody")

    if (
        account.pw_uid == 0
        or account.pw_gid == 0
        or account.pw_uid == inspector.pw_uid
    ):
        raise ValueError("Invalid or shared builder identity")

    groups = os.getgrouplist(builder, account.pw_gid)

    if 0 in groups:
        raise ValueError("Privileged builder group")

    contract = registry.output_contract(family)

    archive.validate_identity_values(
        contract.required[0],
        version,
        contract.architecture,
    )

    source_dir = receiver.validate_absolute_path(source_dir)

    required = {
        f"{name}-{version}-{contract.architecture}.pkg.tar.zst"
        for name in contract.required
    }

    optional = {
        f"{name}-{version}-{contract.architecture}.pkg.tar.zst"
        for name in contract.optional
    }

    # Discover archive names under the builder identity.
    # This does not open or interpret archive contents.
    result = subprocess.run(
        [
            "/usr/bin/python3", "-I", "-B", "-c",
            (
                'import json,os,sys\n'
                'names = []\n'
                'with os.scandir(sys.argv[1]) as entries:\n'
                '    for count, entry in enumerate(entries, 1):\n'
                '        if count > 4096:\n'
                '            sys.exit(1)\n'
                "        if entry.name.endswith('.pkg.tar.zst'):\n"
                '            names.append(entry.name)\n'
                '            if len(names) > 32:\n'
                '                sys.exit(1)\n'
                'payload = json.dumps(sorted(names))\n'
                "if len(payload.encode('ascii')) > 65536:\n"
                '    sys.exit(1)\n'
                'print(payload)\n'
            ),
            source_dir,
        ],
        user=account.pw_uid,
        group=account.pw_gid,
        extra_groups=groups,
        cwd="/",
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": account.pw_dir,
            "LANG": "C.UTF-8",
        },
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=True,
    )

    if len(result.stdout) > 65536:
        raise ValueError("Excessive build output inventory")

    names = json.loads(result.stdout)

    if (
        type(names) is not list
        or any(type(name) is not str for name in names)
        or len(names) != len(set(names))
    ):
        raise ValueError("Invalid build output inventory")

    discovered = set(names)

    if not required <= discovered:
        raise ValueError("Required package output missing")

    if not discovered <= required | optional:
        raise ValueError("Unexpected package output")

    staging = load("stage-protected-candidate.py")

    staging.stage(
        family=family,
        version=version,
        builder=builder,
        source_dir=source_dir,
        candidate_dir=candidate_dir,
        checksums=checksums,
        filenames=sorted(discovered),
    )

    validator = load("validate-protected-candidate.py")

    return validator.validate(
        family=family,
        version=version,
        candidate_dir=candidate_dir,
        checksums=checksums,
        workspace=workspace,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    for name in (
        "family",
        "version",
        "builder",
        "source-dir",
        "candidate-dir",
        "checksums",
        "workspace",
    ):
        parser.add_argument("--" + name, required=True)

    try:
        receipt = prepare(**vars(parser.parse_args()))

        print(
            "PASS: Protected family staged and validated.",
            file=sys.stderr,
        )

        print(json.dumps(
            receipt,
            sort_keys=True,
            allow_nan=False,
        ))

    except Exception as error:
        print(
            f"FAIL: Family preparation: {error}",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
