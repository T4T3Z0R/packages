"""Collect exact-head source-selection evidence without executing PR code.

Only trusted control code performs discovery and metadata resolution.
Candidate manifests, recipes and Git trees are treated as inert data.
This module has no delivery, dispatch or repository mutation authority.
"""

import base64
import hashlib
import json
from urllib.parse import urlencode

from candidate_approval_event import approval_plan, OWNER
from candidate_selection_handoff import plan as handoff_plan
from candidate_selection_pr_writer import render
from discover_upstream import fetch_json
from fixed_recipe_metadata import resolve as resolve_metadata
from merged_selection_validation import collection, owner_approved
from package_release_contract import SUPPORTED, TEMPLATE_PACKAGES
from report_upstream import report
from resolve_candidate import compare_versions

from selection_ci_qualification import (
    BRANCH, SHA, REPOSITORY, WORKFLOW_ID,
    positive_integer, repository_matches, qualified,
)
from selection_notification_io import ENDPOINT_PREFIX, github_get
from selection_pr_eligibility import eligible, MANIFEST
from selection_owner_delivery import same_action

MAX_BLOB = 2 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def endpoint(path):
    return ENDPOINT_PREFIX + path


def ref_sha(read, name):
    row = read(endpoint("git/ref/heads/" + name))

    require(
        row["ref"] == "refs/heads/" + name
        and row["object"]["type"] == "commit"
        and isinstance(row["object"]["sha"], str)
        and SHA.fullmatch(row["object"]["sha"]),
        "Invalid branch identity",
    )

    return row["object"]["sha"]


def commit_object(read, revision):
    require(
        isinstance(revision, str) and SHA.fullmatch(revision),
        "Invalid requested commit",
    )

    row = read(endpoint("git/commits/" + revision))

    require(
        row["sha"] == revision
        and isinstance(row["tree"]["sha"], str)
        and SHA.fullmatch(row["tree"]["sha"])
        and isinstance(row["parents"], list)
        and all(
            isinstance(parent["sha"], str)
            and SHA.fullmatch(parent["sha"])
            for parent in row["parents"]
        ),
        "Invalid Git commit response",
    )

    return row


def tree_entries(read, commit):
    """Read a complete recursive Git tree; never accept truncation."""
    tree = commit["tree"]["sha"]

    result = read(endpoint(
        f"git/trees/{tree}?recursive=1"
    ))

    require(
        result["sha"] == tree
        and result["truncated"] is False
        and isinstance(result["tree"], list),
        "Incomplete Git tree",
    )

    entries = {}

    for entry in result["tree"]:
        path = entry["path"]

        require(
            isinstance(path, str)
            and path
            and not path.startswith("/")
            and not any(
                part in ("", ".", "..")
                for part in path.split("/")
            )
            and "\\" not in path
            and "\x00" not in path
            and path not in entries
            and isinstance(entry["sha"], str)
            and SHA.fullmatch(entry["sha"]),
            "Invalid Git tree entry",
        )

        kind = entry["type"]
        mode = entry["mode"]

        require(
            (kind, mode) in {
                ("tree", "040000"),
                ("blob", "100644"),
                ("blob", "100755"),
                ("blob", "120000"),
                ("commit", "160000"),
            },
            "Unsupported Git tree entry",
        )

        # Directory content changes are represented by their
        # constituent entries. Preserve directory identity so an
        # added or removed directory is not silently ignored.
        entries[path] = (
            kind, mode, None if kind == "tree" else entry["sha"]
        )

    return entries


def changed_paths(before, after):
    return {
        path for path in before.keys() | after.keys()
        if before.get(path) != after.get(path)
    }


def blob_text(read, entries, path):
    kind, mode, digest = entries[path]

    require(
        (kind, mode) == ("blob", "100644"),
        "Expected regular non-executable source file",
    )

    row = read(endpoint("git/blobs/" + digest))

    require(
        row["sha"] == digest
        and row["encoding"] == "base64"
        and type(row["size"]) is int
        and 0 <= row["size"] <= MAX_BLOB
        and isinstance(row["content"], str),
        "Invalid source blob response",
    )

    raw = base64.b64decode(
        "".join(row["content"].splitlines()),
        validate=True,
    )

    require(len(raw) == row["size"], "Blob size mismatch")

    header = f"blob {len(raw)}\0".encode()

    require(
        hashlib.sha1(header + raw).hexdigest() == digest,
        "Git blob identity mismatch",
    )

    return raw.decode("utf-8")


def latest_ci(read, head, branch):
    query = urlencode({
        "branch": branch,
        "head_sha": head,
        "event": "workflow_dispatch",
        "per_page": 100,
        "page": 1,
    })

    result = read(endpoint(
        f"actions/workflows/{WORKFLOW_ID}/runs?{query}"
    ))

    runs = result["workflow_runs"]

    require(
        isinstance(runs, list)
        and type(result["total_count"]) is int
        and result["total_count"] == len(runs)
        and len(runs) <= 100,
        "Incomplete exact-head workflow history",
    )

    seen = set()

    for run in runs:
        require(
            positive_integer(run["id"])
            and run["id"] not in seen
            and run["workflow_id"] == WORKFLOW_ID
            and run["head_sha"] == head
            and run["head_branch"] == branch
            and run["event"] == "workflow_dispatch"
            and repository_matches(run["repository"])
            and repository_matches(run["head_repository"]),
            "Unexpected exact-head workflow identity",
        )

        seen.add(run["id"])

    if not runs:
        return None

    # A newer unsuccessful or unfinished attempt is not hidden
    # by an older successful run.
    summary = max(runs, key=lambda run: run["id"])
    run = read(endpoint(f"actions/runs/{summary['id']}"))

    require(
        run["id"] == summary["id"]
        and run["run_attempt"] == summary["run_attempt"]
        and run["status"] == summary["status"]
        and run["conclusion"] == summary["conclusion"],
        "Workflow state changed during read",
    )

    if run["status"] != "completed":
        return None

    if run["conclusion"] != "success":
        return None

    jobs = read(endpoint(
        f"actions/runs/{run['id']}/jobs?per_page=100"
    ))

    if not qualified(run, jobs, head=head, branch=branch):
        return None

    return run, jobs


def collect(
    number, expected_main, *,
    read=github_get,
    discovery=report,
    metadata=resolve_metadata,
    fetch=fetch_json,
    compare=compare_versions,
):
    """Return an independently verified merge-review plan or None.

    I/O and reconstruction errors propagate for observable handling.
    No notification may be sent on incomplete evidence.
    """
    require(positive_integer(number), "Invalid PR number")
    require(
        isinstance(expected_main, str)
        and SHA.fullmatch(expected_main),
        "Invalid production revision",
    )

    require(
        ref_sha(read, "main") == expected_main,
        "Production main advanced",
    )

    pr_endpoint = endpoint(f"pulls/{number}")
    pr = read(pr_endpoint)

    require(pr["number"] == number, "Unexpected PR number")

    if pr["state"] != "open" or pr["merged"] is not False:
        return None

    if (
        pr["user"]["login"] != "github-actions[bot]"
        or not repository_matches(pr["head"]["repo"])
        or not repository_matches(pr["base"]["repo"])
        or pr["base"]["ref"] != "main"
    ):
        return None

    branch = pr["head"]["ref"]
    head = pr["head"]["sha"]

    if not isinstance(branch, str) or not BRANCH.fullmatch(branch):
        return None

    require(
        isinstance(head, str) and SHA.fullmatch(head),
        "Invalid selection head",
    )

    if pr["base"]["sha"] != expected_main:
        return None

    if ref_sha(read, branch) != head:
        return None

    current = commit_object(read, expected_main)
    candidate_commit = commit_object(read, head)

    if [
        parent["sha"] for parent in candidate_commit["parents"]
    ] != [expected_main]:
        return None

    ci = latest_ci(read, head, branch)

    if ci is None:
        return None

    run, jobs = ci

    match = branch.removeprefix("source-selection/issue-")
    issue_text, package = match.split("-", 1)
    issue_number = int(issue_text)

    require(package in SUPPORTED, "Unsupported selection family")

    issue_endpoint = endpoint(f"issues/{issue_number}")
    issue = read(issue_endpoint)

    if issue.get("state") != "open":
        return None

    history = collection(read, issue_endpoint + "/events")

    old_tree = tree_entries(read, current)
    new_tree = tree_entries(read, candidate_commit)
    paths = changed_paths(old_tree, new_tree)

    expected = {MANIFEST}

    if package not in TEMPLATE_PACKAGES:
        expected.add(f"arch/{package}/PKGBUILD")

    if paths != expected:
        return None

    before_text = blob_text(read, old_tree, MANIFEST)
    after_text = blob_text(read, new_tree, MANIFEST)

    before = json.loads(before_text)
    after = json.loads(after_text)

    event = {
        "action": "labeled",
        "repository": {"full_name": REPOSITORY},
        "sender": {"login": OWNER},
        "label": {"name": "candidate:approved"},
        "issue": issue,
    }

    try:
        approval = approval_plan(event, before)
        owner_approved(history, issue, run["created_at"])
    except ValueError:
        return None

    if approval["package"] != package:
        return None

    # Fresh discovery runs using trusted control code and the exact
    # production manifest, never data supplied by a workflow artifact.
    upstream = discovery(before, package=package)

    initial = eligible(
        pr, issue, history, run, jobs,
        main=expected_main,
        branch_head=head,
        commit=candidate_commit,
        before=before,
        after=after,
        changed_paths=paths,
        upstream=upstream,
    )

    if initial is None:
        return None

    # Use the existing read-only handoff planner in reconstruction
    # mode. Empty PR history means "render the expected proposal",
    # not "authorize creation of a new PR".
    decision = handoff_plan(
        event, issue, upstream, [], before, fetch=fetch
    )

    config = before["packages"][package]

    if package in TEMPLATE_PACKAGES:
        expected_manifest, _ = render(
            before_text, decision, compare=compare
        )
    else:
        recipe_path = f"arch/{package}/PKGBUILD"
        original_recipe = blob_text(read, old_tree, recipe_path)
        proposed_recipe = blob_text(read, new_tree, recipe_path)

        resolved = metadata(
            package, approval["candidate"], config
        )

        expected_manifest, _, expected_recipe = render(
            before_text,
            decision,
            recipe_source=original_recipe,
            metadata=resolved,
            compare=compare,
        )

        require(
            proposed_recipe == expected_recipe,
            "Candidate recipe differs from trusted reconstruction",
        )

    require(
        after_text == expected_manifest,
        "Candidate manifest differs from trusted reconstruction",
    )

    # Re-read mutable inputs after potentially slow upstream
    # verification. Git objects themselves are immutable.
    require(
        ref_sha(read, "main") == expected_main,
        "Production main advanced during collection",
    )

    if ref_sha(read, branch) != head:
        return None

    final_pr = read(pr_endpoint)
    final_issue = read(issue_endpoint)
    final_history = collection(
        read, issue_endpoint + "/events"
    )
    final_ci = latest_ci(read, head, branch)

    if final_ci is None:
        return None

    final_run, final_jobs = final_ci

    if final_issue != issue or final_history != history:
        return None

    final = eligible(
        final_pr, final_issue, final_history,
        final_run, final_jobs,
        main=expected_main,
        branch_head=head,
        commit=candidate_commit,
        before=before,
        after=after,
        changed_paths=paths,
        upstream=upstream,
    )

    if not same_action(initial, final):
        return None

    return final
