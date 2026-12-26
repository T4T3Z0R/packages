"""Trusted transport adapters for source-selection owner alerts.

No autonomous execution. The caller supplies authorization and fresh
eligibility, serializes writers, and handles durable delivery state.
"""

import json
import os
import re
import subprocess
from urllib.parse import urlencode

from candidate_notification_io import issue_comments, PUSHOVER_URL

from selection_owner_delivery import (
    MARKER, RECEIPT, confirm_post,
)

from selection_ci_qualification import (
    REPOSITORY, positive_integer,
)

API_REPO = f"https://api.github.com/repos/{REPOSITORY}"
ENDPOINT_PREFIX = f"repos/{REPOSITORY}/"
MAX_GITHUB_RESPONSE = 16 * 1024 * 1024

ALERT_FIELDS = {"title", "message", "url", "url_title"}

PR_URL = re.compile(
    rf"https://github\.com/{REPOSITORY}/pull/[1-9][0-9]*\Z"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        require(key not in result, "Duplicate response key")
        result[key] = value

    return result


def parse_json(raw, maximum):
    require(isinstance(raw, bytes), "Invalid response type")
    require(0 < len(raw) <= maximum, "Invalid response size")

    return json.loads(raw, object_pairs_hook=unique_object)


def github_environment(env):
    """Never pass notification credentials to GitHub subprocesses."""
    result = {
        key: value
        for key, value in env.items()
        if not key.startswith("PUSHOVER_")
    }

    result["GH_PROMPT_DISABLED"] = "1"
    result["GIT_TERMINAL_PROMPT"] = "0"

    return result


def curl_environment(env):
    """Minimal environment; no GitHub or Pushover credential variables."""
    allowed = {"PATH", "LANG", "LC_ALL", "LC_CTYPE"}

    return {
        key: value
        for key, value in env.items()
        if key in allowed
    }


def github_get(endpoint, *, runner=subprocess.run, env=None):
    require(
        isinstance(endpoint, str)
        and endpoint.startswith(ENDPOINT_PREFIX)
        and not any(c in endpoint for c in ("\n", "\r", "\x00")),
        "Invalid repository endpoint",
    )

    response = runner(
        [
            "gh", "api",
            "--hostname", "github.com",
            "--method", "GET",
            endpoint,
        ],
        check=True,
        capture_output=True,
        timeout=30,
        env=github_environment(
            os.environ if env is None else env
        ),
    )

    return parse_json(response.stdout, MAX_GITHUB_RESPONSE)


def issue_snapshot(issue, number, *, ledger=None):
    """Verify the exact PR or dedicated intervention ledger."""
    if ledger is not None:
        return ledger.snapshot(issue, number)
    endpoint = f"{API_REPO}/issues/{number}"
    pull_url = f"{API_REPO}/pulls/{number}"

    require(isinstance(issue, dict), "Invalid PR issue response")

    require(
        positive_integer(issue.get("id"))
        and type(issue.get("number")) is int
        and issue["number"] == number
        and issue.get("url") == endpoint
        and issue.get("repository_url") == API_REPO
        and isinstance(issue.get("pull_request"), dict)
        and issue["pull_request"].get("url") == pull_url
        and issue.get("state") in ("open", "closed")
        and isinstance(issue.get("updated_at"), str)
        and type(issue.get("comments")) is int
        and 0 <= issue["comments"] <= 10000,
        "Unexpected PR issue identity",
    )

    return (
        issue["id"],
        issue["state"],
        issue["updated_at"],
        issue["comments"],
    )


def read_comments(number, *, read=github_get, ledger=None):
    """Read complete conversation comments and verify stable inventory."""
    require(positive_integer(number), "Invalid PR number")

    endpoint = f"{ENDPOINT_PREFIX}issues/{number}"

    before = issue_snapshot(read(endpoint), number, ledger=ledger)

    comments = issue_comments(read, endpoint, before[3])

    seen = set()

    for comment in comments:
        require(
            isinstance(comment, dict)
            and positive_integer(comment.get("id"))
            and comment["id"] not in seen
            and comment.get("issue_url") == (
                f"{API_REPO}/issues/{number}"
            )
            and isinstance(comment.get("user"), dict)
            and isinstance(comment["user"].get("login"), str)
            and isinstance(comment.get("body"), str),
            "Invalid or overlapping PR comment history",
        )

        seen.add(comment["id"])

    after = issue_snapshot(read(endpoint), number, ledger=ledger)

    require(
        before == after and len(seen) == before[3],
        "PR comment inventory changed during read",
    )

    return comments


def post_comment(
    number, body, *, authorize,
    runner=subprocess.run, env=None, ledger=None, read=github_get,
):
    """Submit one ledger comment. Never retry a mutation."""
    require(positive_integer(number), "Invalid PR number")
    marker = MARKER if ledger is None else ledger.marker

    require(
        isinstance(body, str)
        and body.startswith(marker + "\n")
        and body.count(marker) == 1
        and len(body.encode()) <= 8192,
        "Invalid ledger comment",
    )

    # The caller must verify trusted-main execution and authority.
    if ledger is not None:
        issue_snapshot(read(f"{ENDPOINT_PREFIX}issues/{number}"),
                       number, ledger=ledger)
    require(authorize() is True, "Comment write not authorized")

    response = runner(
        [
            "gh", "api",
            "--hostname", "github.com",
            "--method", "POST",
            f"{ENDPOINT_PREFIX}issues/{number}/comments",
            "--input", "-",
        ],
        input=json.dumps({"body": body}).encode(),
        check=True,
        capture_output=True,
        timeout=30,
        env=github_environment(
            os.environ if env is None else env
        ),
    )

    posted = parse_json(response.stdout, MAX_GITHUB_RESPONSE)

    require(
        isinstance(posted, dict)
        and posted.get("issue_url") == (
            f"{API_REPO}/issues/{number}"
        ),
        "Unexpected posted comment destination",
    )

    confirm_post(posted, body)

    return posted


RUN_URL = re.compile(
    rf"https://github\.com/{REPOSITORY}/actions/runs/[1-9][0-9]*\Z"
)


def validate_payload(payload, *, run_alert=False):
    require(type(run_alert) is bool, "Invalid notification scope")
    require(
        isinstance(payload, dict)
        and set(payload) == ALERT_FIELDS,
        "Invalid notification payload",
    )

    limits = {
        "title": 250,
        "message": 1024,
        "url": 512,
        "url_title": 100,
    }

    for field, maximum in limits.items():
        value = payload[field]

        require(
            isinstance(value, str)
            and 0 < len(value) <= maximum
            and "\x00" not in value,
            "Invalid notification field",
        )

    require(
        (RUN_URL if run_alert else PR_URL).fullmatch(payload["url"]) is not None,
        "Unexpected notification destination",
    )


def send_pushover(
    payload, *, authorize, app_token, user_key,
    runner=subprocess.run, env=None, run_alert=False,
):
    """Submit one bounded HTTPS request, returning acceptance identity."""
    validate_payload(payload, run_alert=run_alert)

    for credential in (app_token, user_key):
        require(
            isinstance(credential, str)
            and 0 < len(credential) <= 256
            and not any(c.isspace() for c in credential),
            "Invalid notification credential",
        )

    require(authorize() is True, "Notification not authorized")

    form = urlencode({
        "token": app_token,
        "user": user_key,
        **payload,
    }).encode()

    response = runner(
        [
            "curl", "-q",
            "--fail", "--silent",
            "--connect-timeout", "5",
            "--max-time", "15",
            "--max-filesize", "65536",
            "--retry", "0",
            "--proto", "=https",
            "--header", "Content-Type: application/x-www-form-urlencoded",
            "--data-binary", "@-",
            "--write-out", "\n%{http_code}",
            PUSHOVER_URL,
        ],
        input=form,
        capture_output=True,
        check=True,
        timeout=20,
        env=curl_environment(
            os.environ if env is None else env
        ),
    )

    raw = response.stdout

    require(
        isinstance(raw, bytes) and len(raw) <= 65540,
        "Invalid Pushover response",
    )

    body, separator, status = raw.rpartition(b"\n")

    require(
        separator == b"\n" and status == b"200",
        "Unconfirmed Pushover response",
    )

    result = parse_json(body, 65536)

    require(
        isinstance(result, dict)
        and type(result.get("status")) is int
        and result["status"] == 1,
        "Unconfirmed Pushover acceptance",
    )

    receipt = result.get("request")

    require(
        isinstance(receipt, str)
        and RECEIPT.fullmatch(receipt) is not None,
        "Invalid Pushover receipt",
    )

    return receipt
