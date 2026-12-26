"""Operational notifications using the existing intervention ledger."""


from github_validation_history import fetch_pages, run_attempt_evidence
from package_intervention_admission import (
    ACTIVE, verify_jobs, result,
)
from package_intervention_delivery import (
    identity,
)
from selection_ci_qualification import (
    REPOSITORY, SHA,
    positive_integer, repository_matches,
)
from selection_notification_collect import endpoint, ref_sha


CONTROLLER = ".github/workflows/package-validation-controller.yml"

FAILURES = {
    "failure", "timed_out", "startup_failure", "action_required",
}



def require(ok, message):
    if not ok:
        raise ValueError(message)


def controller_identity(run, revision):
    require(
        isinstance(run, dict)
        and positive_integer(run.get("id"))
        and positive_integer(run.get("run_attempt"))
        and run.get("path") == CONTROLLER
        and run.get("event") in ("push", "workflow_dispatch")
        and run.get("head_branch") == "main"
        and run.get("head_sha") == revision
        and repository_matches(run.get("repository"))
        and repository_matches(run.get("head_repository"))
        and run.get("status") in ACTIVE | {"completed"}
        and isinstance(run.get("actor"), dict)
        and run["actor"].get("login") == "T4T3Z0R"
        and isinstance(run.get("triggering_actor"), dict)
        and run["triggering_actor"].get("login") == "T4T3Z0R",
        "Unexpected production controller identity",
    )


def snapshot(run):
    fields = (
        "id", "run_attempt", "path", "event",
        "head_branch", "head_sha", "status", "conclusion",
        "actor", "triggering_actor",
    )
    return tuple(run.get(key) for key in fields)


def controller_failure(read, revision, *, allowed):
    """Find the latest unresolved controller failure for current main."""

    require(
        isinstance(revision, str) and SHA.fullmatch(revision),
        "Invalid production revision",
    )

    require(
        ref_sha(read, "main") == revision,
        "Production main advanced",
    )

    runs = fetch_pages(
        read,
        endpoint(
            "actions/workflows/package-validation-controller.yml/runs"
            f"?branch=main&head_sha={revision}"
        ),
        "workflow_runs",
        max_pages=10,
    )

    if not runs:
        return None

    for run in runs:
        controller_identity(run, revision)

    latest = max(runs, key=lambda row: row["id"])

    if (
        latest["status"] != "completed"
        or latest.get("conclusion") not in FAILURES
        or not allowed(latest)
    ):
        return None

    target = endpoint(f"actions/runs/{latest['id']}")
    current = read(target)

    controller_identity(current, revision)

    require(
        snapshot(current) == snapshot(latest),
        "Controller state changed during collection",
    )

    attempt, jobs = run_attempt_evidence(
        read, REPOSITORY,
        current["id"], current["run_attempt"],
    )

    controller_identity(attempt, revision)

    require(
        snapshot(attempt) == snapshot(current),
        "Unexpected controller attempt",
    )

    verify_jobs(current, jobs)

    require(
        all(job.get("status") == "completed" for job in jobs),
        "Controller contains unfinished job evidence",
    )

    # An infrastructure failure can legitimately have zero jobs.
    # Report the workflow failure, not an invented failed job.
    require(
        snapshot(read(target)) == snapshot(current)
        and ref_sha(read, "main") == revision,
        "Controller state changed during final verification",
    )

    admitted = result(
        current, "new_action",
        action="investigate_controller_failure",
    )

    identity(admitted)
    return admitted
