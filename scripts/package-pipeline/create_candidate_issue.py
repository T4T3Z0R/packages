#!/usr/bin/env python3
"""Guard candidate issue creation against existing reviews.

The caller supplies the GitHub API reader and issue creator.
This module makes no network requests or notifications itself.
"""

from candidate_issue_state import classify, matches_candidate
from github_candidate_issues import REPOSITORY, issue_history

TITLE_PREFIX = "Package candidate: "


def create_if_missing(proposal, api, create, *, history=None):
    """Create only an absent candidate in a serialized writer operation.

    A supplied history is the complete live census owned by the caller,
    not discovery evidence from a previous job. Confirmed new records
    are appended to that same census. Existing reviews are independently
    re-read by exact issue number before reuse.
    """
    if not isinstance(proposal, dict):
        raise ValueError("Invalid proposal")

    package = proposal.get("package")
    candidate = proposal.get("candidate")
    title = proposal.get("title")
    body = proposal.get("body")

    if not all(
        isinstance(value, str) and value
        for value in (package, candidate, title, body)
    ):
        raise ValueError("Incomplete candidate proposal")

    if title != f"{TITLE_PREFIX}{package} @ {candidate}":
        raise ValueError("Inconsistent candidate identity")

    if not callable(api) or not callable(create):
        raise ValueError("Missing GitHub operations")

    if history is None:
        history = issue_history(api)

    existing = classify(proposal, history)

    if existing["action"] != "create":
        number = existing["issue_number"]
        prior, = [item for item in history if item["number"] == number]

        current = api(f"repos/{REPOSITORY}/issues/{number}")
        if (
            not isinstance(current, dict)
            or type(current.get("id")) is not int
            or current["id"] != prior["id"]
            or type(current.get("number")) is not int
            or current["number"] != number
        ):
            raise ValueError("Existing issue identity changed")

        if classify(proposal, [current]) != existing:
            raise ValueError("Existing candidate decision changed")

        return {
            "action": "existing",
            "decision": existing["action"],
            "issue_number": existing["issue_number"],
        }

    result = create(title, body)

    if not isinstance(result, dict):
        raise ValueError("Invalid created issue response")

    number = result.get("number")
    identity = result.get("id")

    if (
        type(identity) is not int
        or identity <= 0
        or type(number) is not int
        or number <= 0
        or result.get("title") != title
        or result.get("state") != "open"
        or "pull_request" in result
        or result.get("body") != body
        or not matches_candidate(result, title)
    ):
        raise ValueError("Created issue identity mismatch")

    if any(
        item["id"] == identity or item["number"] == number
        for item in history
    ):
        raise ValueError("Created issue overlaps existing census")

    if classify(proposal, [result]) != {
        "action": "pending", "issue_number": number,
    }:
        raise ValueError("Created candidate is not pending")

    # Do not retry ambiguous writes. Only a fully confirmed response
    # may extend this operation's in-memory census.
    history.append(result)

    return {
        "action": "created",
        "decision": "pending",
        "issue_number": number,
    }
