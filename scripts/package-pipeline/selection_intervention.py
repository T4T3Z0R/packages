"""Read-only detection of actionable source-selection blockers."""

import json
import re
from datetime import datetime, timezone
from urllib.parse import urlencode

from candidate_approval_event import approval_plan, OWNER
from merged_selection_validation import collection, owner_approved
from package_release_contract import SUPPORTED
from selection_ci_qualification import (
    REPOSITORY, SHA, BRANCH, WORKFLOW_ID, WORKFLOW_PATH,
    TRUSTED_ACTORS, positive_integer, repository_matches,
)
from selection_notification_collect import (
    endpoint, ref_sha, commit_object, tree_entries, blob_text, MANIFEST,
)
from selection_notification_io import github_get
from selection_pr_eligibility import MARKER
from selection_owner_delivery import identity
from github_validation_history import fetch_pages
from report_upstream import report

FAILURES = {
    "failure", "timed_out", "startup_failure", "action_required",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def problem_kind(parent, main, mergeable, run):
    if parent != main:
        return "source_selection_stale_base"

    if mergeable is False:
        return "source_selection_conflict"

    if (
        run is not None
        and run["status"] == "completed"
        and run["conclusion"] in FAILURES
    ):
        return "source_selection_ci_failed"

    return None


def latest_guarded_run(read, head, branch):
    query = urlencode({
        "head_sha": head,
        "branch": branch,
        "event": "workflow_dispatch",
    })

    runs = fetch_pages(
        read,
        endpoint(f"actions/workflows/{WORKFLOW_ID}/runs?{query}"),
        "workflow_runs",
        max_pages=1,
    )

    if not runs:
        return None

    for run in runs:
        require(
            positive_integer(run.get("id"))
            and run["workflow_id"] == WORKFLOW_ID
            and run["path"] == WORKFLOW_PATH
            and run["name"] == "Test shared package pipeline"
            and run["event"] == "workflow_dispatch"
            and run["head_sha"] == head
            and run["head_branch"] == branch
            and repository_matches(run["repository"])
            and repository_matches(run["head_repository"]),
            "Unexpected guarded CI inventory",
        )

    latest = max(runs, key=lambda row: row["id"])
    current = read(endpoint(f"actions/runs/{latest['id']}"))

    fields = (
        "id", "workflow_id", "path", "name", "event",
        "head_sha", "head_branch", "repository",
        "head_repository", "status", "conclusion",
        "run_attempt", "actor", "triggering_actor",
    )

    require(
        all(current.get(k) == latest.get(k) for k in fields),
        "CI changed during intervention collection",
    )

    actor = current["actor"]["login"]

    require(
        actor in TRUSTED_ACTORS
        and current["triggering_actor"]["login"] == actor
        and positive_integer(current["run_attempt"]),
        "Unexpected guarded CI authority",
    )

    return current


def upstream_changed(rows, package, selected, candidate):
    """Require a complete authoritative discovery result.

    A changed candidate is not necessarily a newer release.
    Never confuse a discovery failure with a verified change.
    """

    require(
        isinstance(rows, list)
        and len(rows) == 1
        and isinstance(rows[0], dict),
        "Incomplete upstream discovery",
    )

    row = rows[0]
    proposed = row.get("candidate")
    status = row.get("status")

    require(
        row.get("package") == package
        and row.get("selected") == selected
        and isinstance(proposed, str)
        and re.fullmatch(r"[A-Za-z0-9._+-]{1,100}", proposed)
        and status in ("update", "unchanged", "blocked")
        and row.get("reason") != "discovery-error",
        "Unexpected upstream discovery identity",
    )

    return status != "update" or proposed != candidate


def collect_problem(
    number, main, *,
    read=github_get,
    as_of=None,
    discovery=report,
    duplicate=False,
):
    """Return a warning, never merge authorization."""

    require(positive_integer(number), "Invalid PR number")
    require(type(duplicate) is bool, "Invalid collision state")
    require(ref_sha(read, "main") == main, "Production main advanced")

    target = endpoint(f"pulls/{number}")
    pr = read(target)

    require(pr["number"] == number, "Unexpected PR identity")

    if pr["state"] != "open" or pr["merged"] is not False:
        return None

    if (
        pr["user"]["login"] != "github-actions[bot]"
        or not repository_matches(pr["head"]["repo"])
        or not repository_matches(pr["base"]["repo"])
        or pr["base"]["ref"] != "main"
        or pr["base"]["sha"] != main
        or pr["merged_at"] is not None
        or pr["closed_at"] is not None
        or type(pr["draft"]) is not bool
    ):
        return None

    branch = pr["head"]["ref"]
    head = pr["head"]["sha"]

    if not isinstance(branch, str) or not BRANCH.fullmatch(branch):
        return None

    require(
        isinstance(head, str) and SHA.fullmatch(head),
        "Invalid PR head",
    )

    if ref_sha(read, branch) != head:
        return None

    body = pr["body"]

    if not isinstance(body, str):
        return None

    lines = body.splitlines()
    markers = [
        match for line in lines
        if (match := MARKER.fullmatch(line))
    ]

    if (
        len(markers) != 1
        or body.count("t4t3z0r:source-selection:v1") != 1
    ):
        return None

    issue_text, package, candidate = markers[0].groups()
    issue_number = int(issue_text)

    if (
        package not in SUPPORTED
        or branch != f"source-selection/issue-{issue_number}-{package}"
        or pr["title"] != f"Select {package} candidate {candidate}"
    ):
        return None

    commit = commit_object(read, head)
    parents = [row["sha"] for row in commit["parents"]]

    require(len(parents) == 1, "Unexpected selection commit ancestry")

    parent = parents[0]
    run = None

    if not duplicate and parent == main and pr["mergeable"] is not False:
        run = latest_guarded_run(read, head, branch)

    kind = (
        "source_selection_duplicate"
        if duplicate
        else problem_kind(parent, main, pr["mergeable"], run)
    )

    # Reconstruct owner approval against the selection's original
    # parent, not a manifest that may have changed since creation.
    original = commit_object(read, parent)
    tree = tree_entries(read, original)
    before = json.loads(blob_text(read, tree, MANIFEST))

    issue_endpoint = endpoint(f"issues/{issue_number}")
    issue = read(issue_endpoint)

    if issue.get("state") != "open":
        return None

    require(
        issue.get("number") == issue_number
        and positive_integer(issue.get("id")),
        "Unexpected candidate issue identity",
    )

    events = collection(read, issue_endpoint + "/events")

    stamp = as_of or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    event = {
        "action": "labeled",
        "repository": {"full_name": REPOSITORY},
        "sender": {"login": OWNER},
        "label": {"name": "candidate:approved"},
        "issue": issue,
    }

    try:
        approval = approval_plan(event, before)
        owner_approved(events, issue, stamp)
    except ValueError:
        return None

    selected = approval["selected"]

    if (
        approval["authorized"] is not True
        or approval["issue_number"] != issue_number
        or approval["package"] != package
        or approval["candidate"] != candidate
    ):
        return None

    expected = {
        "Review issue:": f"Review issue: #{issue_number}",
        "- Package:": f"- Package: `{package}`",
        "- Previously selected:": f"- Previously selected: `{selected}`",
        "- Proposed source:": f"- Proposed source: `{candidate}`",
    }

    if any(
        [line for line in lines if line.startswith(prefix)] != [value]
        for prefix, value in expected.items()
    ):
        return None

    if kind is None:
        # The original candidate must still match fresh discovery.
        # All owner-approval and PR identity checks precede this read.
        upstream = discovery(before, package=package)

        if not upstream_changed(
            upstream, package, selected, candidate
        ):
            return None

        kind = "source_selection_candidate_changed"

    require(
        ref_sha(read, "main") == main,
        "Production main advanced during intervention collection",
    )

    if (
        ref_sha(read, branch) != head
        or read(target) != pr
        or read(issue_endpoint) != issue
        or collection(read, issue_endpoint + "/events") != events
    ):
        return None

    if run is not None:
        if latest_guarded_run(read, head, branch) != run:
            return None

    result = {
        "action": kind,
        "repository": REPOSITORY,
        "pr_id": pr["id"],
        "pr_number": number,
        "issue_number": issue_number,
        "package": package,
        "selected": selected,
        "candidate": candidate,
        "base": main,
        "head": head,
        "ci_run_id": run["id"] if kind == "source_selection_ci_failed" else None,
        "draft": pr["draft"],
    }

    identity(result)

    return result
