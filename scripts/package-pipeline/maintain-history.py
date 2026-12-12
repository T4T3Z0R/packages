#!/usr/bin/env python3
"""Inspect historical releases or recover existing transactions."""

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from github_validation_history import github_api
from package_fingerprint import git
from package_transport import unique_object
from protected_workflow import REPO, read_main, require_job, verify_execution
from publication_recovery import RecoveryStore
from release_approval_policy import REPOSITORY, require, verify_admission

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = "arch/packages/retention.json"
POLICY = ROOT / POLICY_PATH
WORKFLOW = "maintain-package-history.yml"
RECOVERY_JOB = "Recover historical pruning journals"
MAINTENANCE_ERRORS = (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError)

SPEC = importlib.util.spec_from_file_location(
    "history_publisher",
    Path(__file__).with_name("publish-history.py"),
)
publisher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(publisher)


class RecoveryStopped(ValueError):
    """The run must stop after a recovery boundary fails."""


def admit_recovery(root, api, env):
    require(env.get("HISTORICAL_MAINTENANCE_MODE") == "recover",
            "Historical recovery mode is required")
    revision, run, workflow, jobs = verify_execution(root, api, env, WORKFLOW, "recover")
    matches = [job for job in jobs if job.get("name") == RECOVERY_JOB]
    job = require_job(matches, run, revision, "in_progress", None,
                      "Missing exact active historical recovery job")
    require(read_main(api) == revision, "Historical recovery requires the current main revision")
    environment = verify_admission(api, f"{REPO}/actions/runs/{run}")
    require(read_main(api) == revision, "Main changed during historical recovery admission")
    return revision, run, workflow, job, environment


def configured_packages(policy_text=None):
    policy = json.loads(POLICY.read_text() if policy_text is None else policy_text,
                        object_pairs_hook=unique_object)

    if (
        type(policy["schema_version"]) is not int
        or policy["schema_version"] != 1
        or type(policy["default_previous_versions"]) is not int
        or policy["default_previous_versions"] != 0
    ):
        raise ValueError("Unsupported retention policy")

    packages = policy["previous_versions"]

    if not isinstance(packages, dict):
        raise ValueError("Invalid retention package mapping")

    for package, count in packages.items():
        if (
            not re.fullmatch(r"[a-z][a-z0-9-]*", package)
            or type(count) is not int
            or count < 1
        ):
            raise ValueError("Invalid historical retention policy")

    return packages


def maintain_package(package, retain, *, before_recovery=None, recovery_guard=None):
    release = "arch-history-" + package
    snapshot = publisher.history_snapshot(release)
    names = set(snapshot["assets"])

    if publisher.JOURNAL_NAME not in names:
        publisher.validate_history_inventory(
            names, package, None,
            allow_incomplete_current=False,
        )

        publisher.require_unchanged_snapshot(snapshot)

        return {
            "package": package,
            "release": release,
            "state": "clean",
            "archived_versions": len(names) // 2,
            "retention": retain,
            "over_limit": len(names) // 2 > retain,
        }

    try:
        existing = publisher.load_pruning_journal(release)

        if existing is None:
            raise ValueError("Pending pruning journal disappeared")

        if existing["journal"]["retain"] != retain:
            raise ValueError("Transaction retention policy changed")

        if existing["journal_asset"] != snapshot["assets"][publisher.JOURNAL_NAME]:
            raise ValueError("Pending pruning journal changed")

        publisher.require_unchanged_snapshot(snapshot)

        if before_recovery is None:
            return {
                "package": package,
                "release": release,
                "state": "pending",
                "transaction_state": existing["state"]["state"],
                "remaining_assets": len(existing["state"]["remaining"]),
            }

        journal = existing["journal"]
        observed = publisher.pruning_snapshot(journal, existing["state"]["completed"])
        observed["assets"][publisher.JOURNAL_NAME] = existing["journal_asset"]
        require(snapshot == observed and snapshot["repository"] == REPOSITORY
                and snapshot["release"] == release and journal["package"] == package,
                "Pending pruning transaction differs from the historical destination")

        result = publisher.execute_pruning_transaction(
            release, expected=existing, before_mutation=before_recovery, recovery_guard=recovery_guard,
        )
        require(result["state"] == "complete", "Historical recovery not completed")
        return {
            "package": package,
            "release": release,
            "state": "recovered",
            "deleted_assets": result["deleted"],
        }
    except MAINTENANCE_ERRORS as error:
        if before_recovery is None:
            raise
        # Pending recovery requires consistent authority and confirmed progress.
        raise RecoveryStopped(str(error)) from error


def maintain(recover=False):
    guard = None
    recovery_guard = None
    if recover:
        admission = admit_recovery(ROOT, github_api, os.environ)
        policy = git(ROOT, "show", f"{admission[0]}:{POLICY_PATH}")
        require(POLICY.read_text().strip() == policy, "Recovery retention policy differs from checkout")
        packages = configured_packages(policy)

        def refresh_admission():
            require(admit_recovery(ROOT, github_api, os.environ) == admission,
                    "Historical recovery admission identity changed")
            require(POLICY.read_text().strip() == policy, "Recovery retention policy changed")

        guard = refresh_admission
        recovery_guard = RecoveryStore().idle_guard()
    else:
        packages = configured_packages()

    results = []

    for package, retain in sorted(packages.items()):
        try:
            result = maintain_package(
                package, retain, before_recovery=guard, recovery_guard=recovery_guard,
            )
        except MAINTENANCE_ERRORS as error:
            result = {
                "package": package,
                "release": "arch-history-" + package,
                "state": "failed",
                "error": str(error),
            }
            if isinstance(error, RecoveryStopped):
                results.append(result)
                break

        results.append(result)

    return {
        "mode": "recover" if recover else "inspect",
        "success": all(
            item["state"] != "failed" for item in results
        ),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--recover", action="store_true")
    args = parser.parse_args()

    if not os.environ.get("GH_TOKEN") or not os.environ.get("GH_REPO"):
        raise ValueError("GH_TOKEN and GH_REPO are required")

    result = maintain(recover=args.recover)
    print(json.dumps(result, indent=2))

    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
