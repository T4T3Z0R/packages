"""Project authoritative package history into potential owner actions.

No notification, approval, dispatch, signing, or publication authority.

An observation is not automatically permission to send a notification.
Release intent and existing delivery receipts must be checked separately.
"""

import re
from functools import cache

from evaluate_validation import (
    evaluate, historical_identity, production_scope,
)
from github_validation_history import (
    HistoryBudget, validation_runs,
)
from package_fingerprint import fingerprint
from package_release_contract import CONTRACTS

from selection_ci_qualification import (
    REPOSITORY, repository_matches, positive_integer, SHA,
)

FIELDS = (
    "active_runs",
    "manual_review_runs",
    "published_runs",
    "validated_runs",
)

FAILURES = frozenset({
    "failure",
    "timed_out",
    "startup_failure",
    "action_required",
})

TRUSTED_ACTORS = frozenset({
    "T4T3Z0R",
    "github-actions[bot]",
})

DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_ledger(package, ledger):
    require(
        package in CONTRACTS
        and isinstance(ledger, dict)
        and ledger.get("package") == package
        and type(ledger.get("history_count")) is int
        and ledger["history_count"] >= 0,
        "Invalid package history",
    )

    for field in FIELDS:
        rows = ledger[field]

        require(
            isinstance(rows, list)
            and all(positive_integer(n) for n in rows)
            and len(rows) == len(set(rows))
            and len(rows) <= ledger["history_count"],
            "Invalid history identity collection",
        )

    expected = "needs_validation"

    for field, decision in (
        ("active_runs", "in_flight"),
        ("manual_review_runs", "manual_review"),
        ("published_runs", "published"),
        ("validated_runs", "validated"),
    ):
        if ledger[field]:
            expected = decision
            break

    require(
        ledger["decision"] == expected,
        "Inconsistent authoritative ledger decision",
    )

    return expected


def verify_run(package, run):
    require(
        isinstance(run, dict)
        and positive_integer(run.get("id"))
        and positive_integer(run.get("run_attempt"))
        and run.get("path") == (
            ".github/workflows/" + CONTRACTS[package].workflow
        )
        and run.get("event") == "workflow_dispatch"
        and run.get("head_branch") == "main"
        and repository_matches(run.get("repository"))
        and repository_matches(run.get("head_repository"))
        and isinstance(run.get("head_sha"), str)
        and SHA.fullmatch(run["head_sha"])
        and isinstance(run.get("actor"), dict)
        and run["actor"].get("login") in TRUSTED_ACTORS
        and isinstance(run.get("triggering_actor"), dict)
        and run["triggering_actor"].get("login") in TRUSTED_ACTORS
        and run.get("status") == "completed",
        "Unverified production workflow identity",
    )


def action(package, target, kind, run_id, disposition):
    return {
        "repository": REPOSITORY,
        "package": package,
        "fingerprint": target,
        "action": kind,
        "run_id": run_id,
        "url": (
            f"https://github.com/{REPOSITORY}/actions/runs/{run_id}"
        ),
        "disposition": disposition,
    }


def project(package, target, ledger, *, latest=None):
    """Translate ledger state without granting delivery authority."""

    require(
        isinstance(target, str) and DIGEST.fullmatch(target),
        "Invalid package fingerprint",
    )

    decision = verify_ledger(package, ledger)

    actions = []

    if decision == "in_flight":
        # A subsequent attempt may resolve an earlier failure.
        observation = "operation_in_progress"

    elif decision == "manual_review":
        observation = "release_history_requires_review"

        for run_id in sorted(ledger["manual_review_runs"]):
            actions.append(action(
                package, target,
                "review_release_history",
                run_id,
                "check_existing_notification",
            ))

    elif decision == "published":
        observation = "publication_complete"

    elif decision == "validated":
        observation = "unsigned_candidate_available"

        actions.append(action(
            package, target,
            "review_unsigned_candidate",
            max(ledger["validated_runs"]),
            "verify_outstanding_release_intent",
        ))

    elif latest is None:
        observation = "no_qualified_current_build"

    else:
        verify_run(package, latest)

        if latest.get("conclusion") in FAILURES:
            observation = "current_validation_failed"

            item = action(
                package, target,
                "investigate_unsigned_validation",
                latest["id"],
                "recheck_current_failure_before_delivery",
            )

            item["run_attempt"] = latest["run_attempt"]
            item["revision"] = latest["head_sha"]

            actions.append(item)

        elif latest.get("conclusion") == "cancelled":
            observation = "cancelled_without_retry_authority"

        else:
            observation = "validation_required_without_failure"

    return {
        "package": package,
        "fingerprint": target,
        "ledger_decision": decision,
        "observation": observation,
        "potential_actions": actions,
        "notification_authorized": False,
    }


def inspect(root, revision, package, *, api=None):
    """Evaluate complete production history using existing authority."""

    transport = HistoryBudget() if api is None else api

    # Reuse one consistent read snapshot within this evaluation.
    # A future delivery attempt must independently reconstruct it.
    read = cache(transport)

    target = fingerprint(root, revision, package)

    historical = cache(
        lambda sha, name: historical_identity(root, sha, name)
    )

    ledger = evaluate(
        read, REPOSITORY, package, target, historical
    )

    latest = None

    if ledger["decision"] == "needs_validation":
        runs = validation_runs(read, REPOSITORY, package)

        require(
            len(runs) == ledger["history_count"],
            "Unexpected history inventory change",
        )

        matching = []

        for run in runs:
            if not production_scope(run, REPOSITORY):
                continue

            if historical(run["head_sha"], package) != target:
                continue

            verify_run(package, run)

            require(
                isinstance(run.get("created_at"), str)
                and re.fullmatch(
                    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
                    run["created_at"],
                ),
                "Invalid production run timestamp",
            )

            matching.append(run)

        if matching:
            latest = max(
                matching,
                key=lambda row: (row["created_at"], row["id"]),
            )

    return {
        "revision": revision,
        "ledger": ledger,
        "plan": project(
            package, target, ledger, latest=latest
        ),
    }
