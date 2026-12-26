"""Read-only qualification of guarded source-selection CI evidence.

This module grants no authority to merge, dispatch, sign, or publish.
Live PR eligibility and delivery authorization are separate checks.
"""

import re

REPOSITORY = "T4T3Z0R/packages"
REPOSITORY_ID = 1345506543
WORKFLOW_ID = 418683869
WORKFLOW_PATH = ".github/workflows/test-package-pipeline.yml"

TRUSTED_ACTORS = {
    "T4T3Z0R",
    "github-actions[bot]",
}

SHA = re.compile(r"[0-9a-f]{40}\Z")

BRANCH = re.compile(
    r"source-selection/issue-[1-9][0-9]*-[a-z0-9-]+\Z"
)

REQUIRED_STEPS = frozenset({
    "Set up job",
    "Initialize containers",
    "Verify dispatched revision",
    "Install test dependencies",
    "Checkout repository",
    "Verify package tooling",
    "Validate release policies and candidate decisions",
    "Verify native fixed-recipe metadata parity",
    "Run replacement publisher admission, preparation and recovery tests",
    "Run retention, maintenance and migration tests",
    "Complete job",
})


def positive_integer(value):
    return type(value) is int and value > 0


def repository_matches(value):
    return (
        isinstance(value, dict)
        and value.get("id") == REPOSITORY_ID
        and value.get("full_name") == REPOSITORY
    )


def qualified(run, jobs, *, head, branch):
    """Return True only for substantive exact-head guarded native CI.

    A successful historical run is not sufficient to establish that
    its PR is currently open or otherwise actionable.
    """

    if not isinstance(head, str) or not SHA.fullmatch(head):
        return False

    if not isinstance(branch, str) or not BRANCH.fullmatch(branch):
        return False

    try:
        if not (
            positive_integer(run["id"])
            and run["workflow_id"] == WORKFLOW_ID
            and run["path"] == WORKFLOW_PATH
            and run["name"] == "Test shared package pipeline"
            and repository_matches(run["repository"])
            and repository_matches(run["head_repository"])
            and run["event"] == "workflow_dispatch"
            and type(run["run_attempt"]) is int
            and run["run_attempt"] == 1
            and run["head_branch"] == branch
            and run["head_sha"] == head
            and run["status"] == "completed"
            and run["conclusion"] == "success"
        ):
            return False

        actor = run["actor"]["login"]
        triggering_actor = run["triggering_actor"]["login"]

        if actor not in TRUSTED_ACTORS or triggering_actor != actor:
            return False

        if not (
            type(jobs["total_count"]) is int
            and jobs["total_count"] == 1
            and isinstance(jobs["jobs"], list)
            and len(jobs["jobs"]) == 1
        ):
            return False

        job = jobs["jobs"][0]

        if not (
            positive_integer(job["id"])
            and job["run_id"] == run["id"]
            and type(job["run_attempt"]) is int
            and job["run_attempt"] == 1
            and job["head_sha"] == head
            and job["name"] == "Validate package pipeline"
            and job["status"] == "completed"
            and job["conclusion"] == "success"
        ):
            return False

        steps = job["steps"]

        if not isinstance(steps, list) or not steps:
            return False

        names = [step["name"] for step in steps]

        if any(not isinstance(name, str) for name in names):
            return False

        if len(names) != len(set(names)):
            return False

        if not REQUIRED_STEPS <= set(names):
            return False

        return all(
            step["status"] == "completed"
            and step["conclusion"] == "success"
            for step in steps
        )

    except (KeyError, TypeError, AttributeError, IndexError):
        return False
