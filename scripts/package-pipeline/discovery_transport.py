#!/usr/bin/env python3
"""Direct transport for the two scheduled discovery JSON documents."""

import argparse
import hashlib
import json
import os
import re
import shutil
from pathlib import Path

from package_transport import (
    directory,
    emit_outputs,
    positive_identity,
    read_small,
    require,
    trusted_parent,
    unique_object,
    write_new,
)

MAX_DOCUMENT_BYTES = 1024 * 1024

DOCUMENTS = (
    ("upstream_report", "upstream-report.json"),
    ("candidate_review", "candidate-review.json"),
)


def filenames(run, attempt):
    run = positive_identity(run)
    attempt = positive_identity(attempt)

    return {
        key: f"discovery-{run}-{attempt}-{name}"
        for key, name in DOCUMENTS
    }


def read_document(path):
    data = read_small(path, MAX_DOCUMENT_BYTES)

    document = json.loads(
        data.decode("utf-8", errors="strict"),
        object_pairs_hook=unique_object,
    )

    require(
        isinstance(document, list)
        and all(isinstance(item, dict) for item in document),
        "Invalid discovery document structure",
    )

    return data


def prepare(source, destination, *, run, attempt):
    source = directory(source)
    destination = Path(destination)
    trusted_parent(destination)

    names = filenames(run, attempt)
    outputs = {}

    documents = {
        key: read_document(source / name)
        for key, name in DOCUMENTS
    }

    destination.mkdir(mode=0o700)

    try:
        for key, data in documents.items():
            write_new(destination / names[key], data)

            outputs[f"{key}_filename"] = names[key]
            outputs[f"{key}_sha256"] = (
                hashlib.sha256(data).hexdigest()
            )

        outputs["producer_attempt"] = attempt

        outputs["diagnostic_name"] = (
            f"upstream-report-{run}"
            if attempt == "1"
            else f"upstream-report-{run}-{attempt}"
        )

        return outputs

    except BaseException:
        shutil.rmtree(destination)
        raise


def receive(source, destination, *, run, attempt, digests):
    source = directory(source)
    destination = Path(destination)
    trusted_parent(destination)

    names = filenames(run, attempt)

    require(
        set(digests) == set(names),
        "Invalid discovery digest inventory",
    )

    require(
        {entry.name for entry in source.iterdir()}
        == set(names.values()),
        "Unexpected discovery artifact inventory",
    )

    documents = {}

    for key, name in DOCUMENTS:
        expected = digests[key]

        require(
            isinstance(expected, str)
            and re.fullmatch(r"[0-9a-f]{64}", expected),
            "Invalid discovery digest",
        )

        data = read_document(source / names[key])

        require(
            hashlib.sha256(data).hexdigest() == expected,
            "Discovery artifact checksum mismatch",
        )

        documents[name] = data

    destination.mkdir(mode=0o700)

    try:
        for name, data in documents.items():
            write_new(destination / name, data)

    except BaseException:
        shutil.rmtree(destination)
        raise


def main():
    os.umask(0o077)

    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("operation", choices=("prepare", "receive"))
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--run", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--upstream-report-sha256")
    parser.add_argument("--candidate-review-sha256")

    args = parser.parse_args()

    arguments = {
        "run": args.run,
        "attempt": args.attempt,
    }

    if args.operation == "prepare":
        emit_outputs(
            prepare(
                args.source,
                args.destination,
                **arguments,
            )
        )
    else:
        receive(
            args.source,
            args.destination,
            digests={
                "upstream_report": args.upstream_report_sha256,
                "candidate_review": args.candidate_review_sha256,
            },
            **arguments,
        )

    print(f"PASS: Discovery transport {args.operation}.")


if __name__ == "__main__":
    main()
