#!/usr/bin/env python3
"""Validate scheduled discovery and isolate stale proposals.

Read-only. Does not create issues or authorize packaging.
"""

import argparse
import json
from pathlib import Path

from candidate_review import plan
from report_upstream import report
from verify_candidate_batch import indexed


def verify(manifest, earlier, fresh):
    if not isinstance(manifest, dict):
        raise ValueError("Invalid manifest")

    packages = manifest.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("Invalid package registry")

    approved = {}

    for name, config in packages.items():
        if not isinstance(config, dict):
            raise ValueError("Malformed package configuration")
        if config.get("status") != "approved":
            continue
        if config.get("auto_publish") is not False:
            raise ValueError("Automatic publication enabled")
        approved[name] = config

    if not approved:
        raise ValueError("No approved packages")

    def index(records, label):
        if not isinstance(records, list):
            raise ValueError(f"Invalid {label} report")

        result = {}

        for item in records:
            if not isinstance(item, dict):
                raise ValueError(f"Malformed {label} entry")

            name = item.get("package")
            if name not in approved:
                raise ValueError(f"Unexpected {label} package")
            if name in result:
                raise ValueError(f"Duplicate {label} package")

            config = approved[name]

            for field, expected in (
                ("selected", config["source_ref"]),
                ("policy", config["release_policy"]),
                ("upstream", config["upstream"]),
            ):
                if item.get(field) != expected:
                    raise ValueError(
                        f"{name}: inconsistent {label} {field}"
                    )

            if item.get("status") not in (
                "update", "unchanged", "blocked"
            ):
                raise ValueError(f"{name}: invalid {label} status")

            if not isinstance(item.get("candidate"), str):
                raise ValueError(f"{name}: invalid candidate")

            result[name] = item

        if set(result) != set(approved):
            raise ValueError(f"Incomplete {label} report")

        return result

    original = index(earlier, "original")
    current = index(fresh, "fresh")

    changed = sorted(
        name for name in approved
        if original[name] != current[name]
    )

    if changed:
        raise ValueError(
            "Upstream changed since discovery: "
            + ", ".join(changed)
        )

    return len(approved)



def revalidate(manifest, earlier, *, discover=report):
    """Recheck only original updates; return exact eligible rows and evidence."""
    # Full original inventory and manifest identity remain mandatory.
    verify(manifest, earlier, earlier)
    proposals = plan(earlier)
    by_package = {row["package"]: row for row in earlier}

    eligible = []
    evidence = []

    for proposal in proposals:
        name = proposal["package"]
        original = by_package[name]

        fresh = discover(
            manifest, package=name, isolate_failures=True,
        )

        # Require exactly this family and its current selected source.
        # Malformed internal evidence is not an upstream outage.
        scoped = {"packages": {name: manifest["packages"][name]}}
        verify(scoped, fresh, fresh)
        current, = fresh

        if current == original:
            outcome = "eligible"
            eligible.append(current)
        elif current.get("reason") == "discovery-error":
            outcome = "discovery-error"
        else:
            outcome = "stale"

        evidence.append({
            "package": name,
            "outcome": outcome,
            "original": original,
            "fresh": current,
        })

    return eligible, evidence


def filter_prewrite(manifest, earlier, eligible, before):
    """Restrict complete original review history to the verified write set."""
    verify(manifest, earlier, earlier)

    original = plan(earlier)
    selected = plan(eligible)
    expected = {
        (item["package"], item["candidate"]) for item in original
    }
    previous = indexed(before, expected, "original prewrite")

    original_rows = {
        item["package"]: item for item in earlier
        if item["status"] == "update"
    }

    for row in eligible:
        if original_rows.get(row["package"]) != row:
            raise ValueError("Unexpected or changed eligible proposal")

    return [
        previous[(item["package"], item["candidate"])]
        for item in selected
    ]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--manifest", type=Path,
        default=Path("arch/packages/manifest.json"),
    )
    commands = parser.add_subparsers(dest="command", required=True)

    recheck = commands.add_parser("revalidate")
    recheck.add_argument("earlier", type=Path)
    recheck.add_argument("eligible", type=Path)
    recheck.add_argument("evidence", type=Path)

    filtering = commands.add_parser("filter-prewrite")
    filtering.add_argument("earlier", type=Path)
    filtering.add_argument("eligible", type=Path)
    filtering.add_argument("prewrite", type=Path)
    filtering.add_argument("output", type=Path)

    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    earlier = json.loads(args.earlier.read_text())

    if args.command == "revalidate":
        eligible, evidence = revalidate(manifest, earlier)
        write_json(args.eligible, eligible)
        write_json(args.evidence, evidence)
        for row in evidence:
            print(f"{row['package']}: {row['outcome']}")
        print(f"Eligible current proposals: {len(eligible)}")
    else:
        filtered = filter_prewrite(
            manifest, earlier,
            json.loads(args.eligible.read_text()),
            json.loads(args.prewrite.read_text()),
        )
        write_json(args.output, filtered)


if __name__ == "__main__":
    main()
