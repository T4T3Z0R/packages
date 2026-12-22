#!/usr/bin/env python3
"""Verify candidate issue writes and identify newly created reviews.

No GitHub writes, notifications, builds, signing, or publication.
Shares identity checks with the bounded single-candidate verifier.
"""

import argparse
import json
import sys
import time
from pathlib import Path

from candidate_review import plan
from github_validation_history import github_api
from run_candidate_reviews import run
from verify_candidate_write import (
    MAX_READS,
    RETRY_DELAY_SECONDS,
    check_observation,
    validate_evidence,
)


def indexed(records, expected, label):
    if not isinstance(records, list):
        raise ValueError(f"Invalid {label} collection")

    result = {}

    for record in records:
        if not isinstance(record, dict):
            raise ValueError(f"Malformed {label} record")

        package = record.get("package")
        candidate = record.get("candidate")

        if (
            not isinstance(package, str)
            or not isinstance(candidate, str)
        ):
            raise ValueError(f"Invalid {label} identity")

        key = (package, candidate)

        if key in result:
            raise ValueError(f"Duplicate {label} identity")

        result[key] = record

    if set(result) != expected:
        raise ValueError(f"Incomplete or unexpected {label} history")

    return result


def verify_batch(report, before, writes, reader, *,
                 pause=time.sleep):
    """Verify the complete batch against one fresh census per read round.

    reader(report) evaluates every proposal against one complete issue
    inventory. Only missing newly created issues permit another round.
    No notification or write is performed here.
    """
    if not callable(reader) or not callable(pause):
        raise ValueError("Missing read-only reader")

    proposals = plan(report)
    keys = [
        (p["package"], p["candidate"]) for p in proposals
    ]
    expected = set(keys)

    if len(expected) != len(keys):
        raise ValueError("Duplicate proposal identity")

    previous = indexed(before, expected, "prewrite")
    written = indexed(writes, expected, "write")

    numbers = set()

    for key in keys:
        write = written[key]
        validate_evidence(previous[key], write)

        number = write["issue_number"]
        if number in numbers:
            raise ValueError("Duplicate write issue number")
        numbers.add(number)

    if not keys:
        return []

    for attempt in range(1, MAX_READS + 1):
        observed = indexed(reader(report), expected, "postwrite")
        created = []
        missing = []

        # Recheck every candidate on every round. A contradictory
        # identity or decision must abort even if another issue is
        # temporarily absent. Never release a partial verified set.
        for key in keys:
            write = written[key]
            after = check_observation(write, observed[key])

            if after is None:
                missing.append(write["issue_number"])
            elif write["action"] == "created":
                created.append({
                    "package": key[0],
                    "candidate": key[1],
                    "issue_number": after["issue_number"],
                })

        if not missing:
            return created

        if attempt == MAX_READS:
            raise RuntimeError(
                f"Created issues {missing} absent after "
                f"{MAX_READS} read-only history checks"
            )

        print(
            f"Read-only history lag for issues {missing}; "
            f"retrying ({attempt}/{MAX_READS - 1})",
            file=sys.stderr,
            flush=True,
        )
        pause(RETRY_DELAY_SECONDS)

    raise AssertionError("Unreachable retry limit")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("prewrite", type=Path)
    parser.add_argument("writes", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    report = json.loads(args.report.read_text())
    before = json.loads(args.prewrite.read_text())
    writes = json.loads(args.writes.read_text())

    created = verify_batch(
        report,
        before,
        writes,
        lambda items: run(items, github_api),
    )

    args.output.write_text(
        json.dumps(created, indent=2, sort_keys=True) + "\n"
    )

    print(json.dumps(
        {"verified_new_issues": len(created)},
        sort_keys=True,
    ))


if __name__ == "__main__":
    main()
