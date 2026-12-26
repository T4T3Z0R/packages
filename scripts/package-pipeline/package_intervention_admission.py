"""Read-only admission of package-run intervention notifications.

This module distinguishes missing notification coverage from ambiguous
existing delivery. It grants no repository mutation or delivery authority.
"""

from package_release_contract import CONTRACTS
from package_intervention_plan import DIGEST, FAILURES
from release_approval_policy import verify as verify_policy
from github_validation_history import run_attempt_evidence
from selection_ci_qualification import (
    REPOSITORY, SHA, positive_integer, repository_matches,
)

OWNER = "T4T3Z0R"
BOT = "github-actions[bot]"
ENVIRONMENT = "arch-repo-publish"

PUBLISHERS = {
    ".github/workflows/" + contract.workflow: package
    for package, contract in CONTRACTS.items()
}

OPERATIONS = {
    ".github/workflows/maintain-package-pool.yml":
        "maintain",
    ".github/workflows/recover-package-publication.yml":
        "restore",
}

ACTIVE = {
    "queued", "pending", "in_progress",
    "waiting", "requested",
}

APPROVAL_JOB = "Notify signing approval ready"
APPROVAL_STEP = "Send Pushover approval notification"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run_identity(run):
    require(
        isinstance(run, dict)
        and positive_integer(run.get("id"))
        and positive_integer(run.get("run_attempt"))
        and run.get("event") == "workflow_dispatch"
        and run.get("head_branch") == "main"
        and repository_matches(run.get("repository"))
        and repository_matches(run.get("head_repository"))
        and isinstance(run.get("head_sha"), str)
        and SHA.fullmatch(run["head_sha"])
        and isinstance(run.get("actor"), dict)
        and run["actor"].get("login") in (OWNER, BOT)
        and isinstance(run.get("triggering_actor"), dict)
        and run["triggering_actor"].get("login") in (OWNER, BOT)
        and run.get("status") in ACTIVE | {"completed"},
        "Unverified production run",
    )

    path = run.get("path")

    require(
        path in PUBLISHERS or path in OPERATIONS,
        "Unexpected intervention workflow",
    )

    if path in OPERATIONS:
        require(
            run["actor"]["login"] == OWNER
            and run["triggering_actor"]["login"] == OWNER,
            "Protected operation requires owner initiation",
        )

    return path


def verify_jobs(run, jobs):
    require(isinstance(jobs, list), "Incomplete job evidence")

    seen = set()
    names = set()

    for job in jobs:
        require(
            isinstance(job, dict)
            and positive_integer(job.get("id"))
            and job["id"] not in seen
            and job.get("run_id") == run["id"]
            and job.get("run_attempt") == run["run_attempt"]
            and job.get("head_sha") == run["head_sha"]
            and isinstance(job.get("name"), str)
            and job["name"]
            and job["name"] not in names,
            "Unexpected or duplicate job identity",
        )

        seen.add(job["id"])
        names.add(job["name"])

    return {job["name"]: job for job in jobs}


def pending_owner_approval(pending):
    require(
        isinstance(pending, list),
        "Invalid pending deployment evidence",
    )

    if not pending:
        return False

    require(
        len(pending) == 1,
        "Unexpected pending deployment inventory",
    )

    row = pending[0]

    require(
        isinstance(row, dict)
        and isinstance(row.get("environment"), dict)
        and row["environment"].get("name") == ENVIRONMENT
        and positive_integer(row["environment"].get("id")),
        "Unexpected pending deployment environment",
    )

    reviewers = row.get("reviewers")

    require(
        isinstance(reviewers, list)
        and len(reviewers) == 1
        and reviewers[0].get("type") == "User"
        and isinstance(reviewers[0].get("reviewer"), dict)
        and reviewers[0]["reviewer"].get("login") == OWNER,
        "Unexpected pending deployment reviewer",
    )

    # current_user_can_approve describes the API token's
    # identity, not necessarily the repository owner.
    return True


def step_state(job, name):
    """Do not interpret missing evidence as a failed send."""

    if job is None:
        return "unknown"

    if job.get("status") != "completed":
        return "pending"

    if job.get("conclusion") == "skipped":
        return "not_attempted"

    steps = job.get("steps")

    if not isinstance(steps, list):
        return "unknown"

    matches = [
        step for step in steps
        if isinstance(step, dict)
        and step.get("name") == name
    ]

    if len(matches) != 1:
        return "unknown"

    step = matches[0]

    if step.get("status") != "completed":
        return "unknown"

    conclusion = step.get("conclusion")

    if conclusion == "success":
        return "reported_success"

    if conclusion == "skipped":
        return "not_attempted"

    return "possibly_attempted"


def result(run, disposition, action=None, package=None):
    return {
        "repository": REPOSITORY,
        "run_id": run["id"],
        "run_attempt": run["run_attempt"],
        "revision": run["head_sha"],
        "package": package,
        "disposition": disposition,
        "action": action,
        "url": (
            f"https://github.com/{REPOSITORY}"
            f"/actions/runs/{run['id']}"
        ),
        "notification_authorized": False,
    }


def matches_failure_plan(
    run, package, plan,
    action="investigate_unsigned_validation",
):
    if not isinstance(plan, dict):
        return False

    target = plan.get("fingerprint")

    return (
        plan.get("repository") == REPOSITORY
        and plan.get("package") == package
        and plan.get("action") == action
        and plan.get("run_id") == run["id"]
        and plan.get("run_attempt") == run["run_attempt"]
        and plan.get("revision") == run["head_sha"]
        and isinstance(target, str)
        and DIGEST.fullmatch(target) is not None
    )


def admit(
    run, jobs, pending, *,
    current_main,
    failure_plan=None,
    signing_policy_verified=False,
):
    """Return a missing-coverage action only for verified evidence.

    The caller must reconstruct the authoritative ledger, verify
    current state again before delivery, and persist a delivery claim.
    """

    path = run_identity(run)
    by_name = verify_jobs(run, jobs)

    require(
        isinstance(current_main, str)
        and SHA.fullmatch(current_main),
        "Invalid current main",
    )

    has_pending = pending_owner_approval(pending)

    if has_pending:
        require(
            run["status"] in ACTIVE,
            "Completed run has pending deployment",
        )

        require(
            signing_policy_verified is True,
            "Signing environment policy not verified",
        )

        if run["head_sha"] != current_main:
            return result(
                run, "stale_pending_operation",
                package=PUBLISHERS.get(path),
            )

    if path in OPERATIONS:
        operation = OPERATIONS[path]

        if has_pending:
            return result(
                run, "new_action",
                action=f"approve_{operation}",
            )

        # Operation completion already has a protected
        # operation-result notification path.
        return result(run, "existing_operation_coverage")

    package = PUBLISHERS[path]

    validation = by_name.get(
        CONTRACTS[package].validation_job
    )

    approval = by_name.get(APPROVAL_JOB)

    publication_jobs = [
        job for name, job in by_name.items()
        if name.startswith("Sign and publish")
    ]

    require(
        len(publication_jobs) <= 1,
        "Ambiguous publication job",
    )

    publication = (
        publication_jobs[0]
        if publication_jobs else None
    )

    if (
        publication is not None
        and publication.get("status") == "completed"
        and publication.get("conclusion") == "success"
    ):
        require(
            not has_pending,
            "Completed publication still awaits approval",
        )

        # A failed optional notification does not invalidate
        # successful publication or request another approval.
        return result(
            run, "publication_complete",
            package=package,
        )

    if has_pending:
        require(
            validation is not None
            and validation.get("status") == "completed"
            and validation.get("conclusion") == "success",
            "Pending signing without successful validation",
        )

        state = step_state(approval, APPROVAL_STEP)

        if state == "reported_success":
            return result(
                run, "existing_approval_notification",
                package=package,
            )

        if state == "not_attempted":
            return result(
                run, "new_action",
                action="approve_publication",
                package=package,
            )

        # In-flight or ambiguous legacy delivery may still
        # have reached the owner. Never blindly resend.
        return result(
            run, "approval_delivery_unconfirmed",
            package=package,
        )

    if run["status"] != "completed":
        return result(
            run, "operation_in_progress",
            package=package,
        )

    if run.get("conclusion") == "cancelled":
        return result(
            run, "cancelled_without_retry_authority",
            package=package,
        )

    if (
        matches_failure_plan(run, package, failure_plan)
        and run.get("conclusion") in FAILURES
        and validation is not None
        and validation.get("status") == "completed"
        and validation.get("conclusion") in FAILURES
        and approval is not None
        and approval.get("conclusion") == "skipped"
        and publication is not None
        and publication.get("conclusion") == "skipped"
    ):
        admitted = result(
            run, "new_action",
            action="investigate_unsigned_validation",
            package=package,
        )

        admitted["fingerprint"] = failure_plan["fingerprint"]

        return admitted

    # An authoritative manual-review ledger can block release
    # progress even when the workflow itself reported success.
    # Only notify here if both existing notification-bearing
    # protected jobs demonstrably never ran.
    if (
        matches_failure_plan(
            run, package, failure_plan,
            action="review_release_history",
        )
        and approval is not None
        and approval.get("status") == "completed"
        and approval.get("conclusion") == "skipped"
        and publication is not None
        and publication.get("status") == "completed"
        and publication.get("conclusion") == "skipped"
    ):
        admitted = result(
            run, "new_action",
            action="review_release_history",
            package=package,
        )

        admitted["fingerprint"] = failure_plan["fingerprint"]

        return admitted

    if run.get("conclusion") == "success":
        return result(
            run, "no_new_intervention",
            package=package,
        )

    # Failure after validation may already have generated
    # an approval or protected publisher result notification.
    return result(
        run, "existing_or_unconfirmed_failure_coverage",
        package=package,
    )


def collect(
    read, number, current_main, *,
    failure_plan=None,
):
    """Read exact attempt, jobs and live pending deployment state."""

    require(positive_integer(number), "Invalid run ID")

    endpoint = f"repos/{REPOSITORY}/actions/runs/{number}"

    initial = read(endpoint)

    run_identity(initial)

    require(
        initial["id"] == number,
        "Unexpected run ID",
    )

    attempt, jobs = run_attempt_evidence(
        read, REPOSITORY, number,
        initial["run_attempt"],
    )

    def snapshot(run):
        return (
            run["id"],
            run["run_attempt"],
            run["path"],
            run["head_sha"],
            run["head_branch"],
            run["status"],
            run.get("conclusion"),
        )

    require(
        snapshot(initial) == snapshot(attempt),
        "Workflow state changed during collection",
    )

    pending = read(endpoint + "/pending_deployments")

    verified = False

    if pending_owner_approval(pending):
        verify_policy(read)
        verified = True

    final = read(endpoint)

    require(
        snapshot(final) == snapshot(initial)
        and read(endpoint + "/pending_deployments") == pending,
        "Workflow or approval state changed during collection",
    )

    return admit(
        final, jobs, pending,
        current_main=current_main,
        failure_plan=failure_plan,
        signing_policy_verified=verified,
    )
