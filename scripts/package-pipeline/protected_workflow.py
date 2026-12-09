"""Shared execution evidence for protected package workflow jobs."""

from github_validation_history import run_attempt_evidence
from package_fingerprint import SHA, git
from package_transport import positive_identity
from release_approval_policy import REPOSITORY, require

REPO = f"repos/{REPOSITORY}"
# Stable repository identity recorded in W01 Actions artifact evidence.
REPOSITORY_ID = 1345506543


def object_matches(record, expected):
    return isinstance(record, dict) and all(
        field in record and type(record[field]) is type(value)
        and record[field] == value for field, value in expected.items()
    )


def verify_execution(root, api, env, workflow_file, job):
    workflow = f".github/workflows/{workflow_file}"
    require(object_matches(dict(env), {
        "GITHUB_REPOSITORY": REPOSITORY, "GH_REPO": REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
        "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/{workflow}@refs/heads/main",
        "GITHUB_JOB": job,
    }), "Unexpected protected workflow context")
    revision = env.get("GITHUB_SHA", "")
    require(SHA.fullmatch(revision) and env.get("GITHUB_WORKFLOW_SHA") == revision
            and git(root, "rev-parse", "HEAD") == revision,
            "Protected checkout or workflow revision mismatch")
    run_id = int(positive_identity(env.get("GITHUB_RUN_ID")))
    attempt = int(positive_identity(env.get("GITHUB_RUN_ATTEMPT")))
    # Review history is scoped to the run, with no attempt attribution.
    require(attempt == 1, "Protected execution requires a first attempt")
    registered = api(f"{REPO}/actions/workflows/{workflow_file}")
    require(isinstance(registered, dict) and registered.get("path") == workflow
            and type(registered.get("id")) is int and registered["id"] > 0,
            "Protected workflow registration mismatch")
    run, jobs = run_attempt_evidence(api, REPOSITORY, run_id, attempt)
    require(object_matches(run, {
        "id": run_id, "run_attempt": attempt, "workflow_id": registered["id"],
        "head_sha": revision, "head_branch": "main", "event": "workflow_dispatch",
        "status": "in_progress",
    }), "Protected run, workflow or attempt mismatch")
    for field in ("repository", "head_repository"):
        require(object_matches(run.get(field), {
            "id": REPOSITORY_ID, "full_name": REPOSITORY,
        }), "Protected run repository mismatch")
    return revision, run_id, registered["id"], jobs


def require_job(matches, run_id, revision, status, conclusion, description):
    require(len(matches) == 1 and object_matches(matches[0], {
        "run_id": run_id, "head_sha": revision,
        "status": status, "conclusion": conclusion,
    }) and ("run_attempt" not in matches[0]
            or object_matches(matches[0], {"run_attempt": 1})), description)
    return matches[0]["id"]


def read_main(api):
    branch = api(f"{REPO}/branches/main")
    commit = branch.get("commit") if isinstance(branch, dict) else None
    sha = commit.get("sha") if isinstance(commit, dict) else None
    require(isinstance(sha, str) and SHA.fullmatch(sha)
            and branch.get("name") == "main", "Missing current main revision")
    return sha
