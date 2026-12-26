"""Read-only eligibility of a CI-qualified source-selection PR.

All snapshots must be obtained independently by trusted control code.

This module does not fetch, execute candidate code, send notifications,
approve candidates, mark PRs ready, merge, dispatch, sign, or publish.
"""

import re

from candidate_approval_event import approval_plan, OWNER
from merged_selection_validation import (
    changed_source,
    owner_approved,
)
from select_package_validation import TEMPLATE_PACKAGES
from selection_ci_qualification import (
    SHA,
    REPOSITORY,
    positive_integer,
    repository_matches,
    qualified,
)

MANIFEST = "arch/packages/manifest.json"

MARKER = re.compile(
    r"<!-- t4t3z0r:source-selection:v1 "
    r"issue=([1-9][0-9]*) "
    r"package=([a-z0-9-]+) "
    r"candidate=([A-Za-z0-9._+-]{1,100}) -->"
)

SOURCE = re.compile(r"[A-Za-z0-9._+-]{1,100}\Z")


def eligible(
    pr, issue, events, run, jobs, *,
    main, branch_head, commit,
    before, after, changed_paths, upstream,
):
    """Return an actionable merge-review record, or None.

    Changed paths and manifests must come from the exact Git objects,
    not from untrusted PR descriptions or workflow artifacts.
    """

    try:
        if not (
            isinstance(main, str)
            and SHA.fullmatch(main)
            and isinstance(branch_head, str)
            and SHA.fullmatch(branch_head)
            and main != branch_head
        ):
            return None

        if not (
            positive_integer(pr["id"])
            and positive_integer(pr["number"])
            and pr["state"] == "open"
            and pr["merged"] is False
            and pr["merged_at"] is None
            and pr["closed_at"] is None
            and type(pr["draft"]) is bool
            and pr["mergeable"] is True
            and pr["user"]["login"] == "github-actions[bot]"
            and repository_matches(pr["head"]["repo"])
            and repository_matches(pr["base"]["repo"])
            and pr["base"]["ref"] == "main"
            and pr["base"]["sha"] == main
            and pr["head"]["sha"] == branch_head
        ):
            return None

        head = pr["head"]["sha"]
        branch = pr["head"]["ref"]
        body = pr["body"]

        if not isinstance(body, str):
            return None

        lines = body.splitlines()

        markers = [
            match
            for line in lines
            if (match := MARKER.fullmatch(line))
        ]

        if len(markers) != 1:
            return None

        if body.count(
            "t4t3z0r:source-selection:v1"
        ) != 1:
            return None

        issue_text, package, candidate = markers[0].groups()
        number = int(issue_text)

        if not (
            branch == f"source-selection/issue-{number}-{package}"
            and pr["title"] == f"Select {package} candidate {candidate}"
            and [
                line for line in lines
                if line.startswith("Review issue: #")
            ] == [f"Review issue: #{number}"]
        ):
            return None

        if not qualified(run, jobs, head=head, branch=branch):
            return None

        # A CI-qualified branch must still be based on current main.
        if not (
            commit["sha"] == head
            and [p["sha"] for p in commit["parents"]] == [main]
        ):
            return None

        # Reuse the real production approval verifier.
        if not (
            positive_integer(issue["id"])
            and issue["number"] == number
            and issue["state"] == "open"
        ):
            return None

        approval = approval_plan({
            "action": "labeled",
            "repository": {"full_name": REPOSITORY},
            "sender": {"login": OWNER},
            "label": {"name": "candidate:approved"},
            "issue": issue,
        }, before)

        # The synthetic event above is only a schema adapter.
        # Actual owner identity is established by GitHub issue history.
        owner_approved(events, issue, run["created_at"])

        selected = approval["selected"]

        if not (
            approval["authorized"] is True
            and approval["issue_number"] == number
            and approval["package"] == package
            and approval["candidate"] == candidate
            and isinstance(selected, str)
            and SOURCE.fullmatch(selected)
            and selected != candidate
        ):
            return None

        if any(lines.count(line) != 1 for line in (
            f"- Package: `{package}`",
            f"- Previously selected: `{selected}`",
            f"- Proposed source: `{candidate}`",
        )):
            return None

        # Reject changes outside the approved registry transition.
        if (
            {k: v for k, v in before.items() if k != "packages"}
            !=
            {k: v for k, v in after.items() if k != "packages"}
        ):
            return None

        change = changed_source(before, after)

        if change is None:
            return None

        changed_package, old, new, config = change

        if (changed_package, old, new) != (
            package, selected, candidate
        ):
            return None

        expected_paths = {MANIFEST}

        if package not in TEMPLATE_PACKAGES:
            recipe = f"arch/{package}/PKGBUILD"

            if config["recipe"] != recipe:
                return None

            expected_paths.add(recipe)

        if not isinstance(changed_paths, (list, tuple, set, frozenset)):
            return None

        if not (
            len(changed_paths) == len(expected_paths)
            and set(changed_paths) == expected_paths
            and type(pr["changed_files"]) is int
            and pr["changed_files"] == len(expected_paths)
        ):
            return None

        # A stale upstream selection must not trigger a merge alert.
        if not isinstance(upstream, list):
            return None

        rows = [
            row for row in upstream
            if isinstance(row, dict)
            and row.get("package") == package
        ]

        if len(rows) != 1:
            return None

        row = rows[0]

        if not (
            row.get("status") == "update"
            and row.get("selected") == selected
            and row.get("candidate") == candidate
        ):
            return None

        return {
            "action": "source_selection_merge_review",
            "repository": REPOSITORY,
            "pr_id": pr["id"],
            "pr_number": pr["number"],
            "issue_number": number,
            "package": package,
            "selected": selected,
            "candidate": candidate,
            "base": main,
            "head": head,
            "ci_run_id": run["id"],
            "draft": pr["draft"],
        }

    except (
        KeyError, TypeError, AttributeError,
        IndexError, ValueError, OverflowError,
    ):
        return None
