"""Run-based notification ledger. All mutations use injected adapters."""

import json
from dataclasses import dataclass

from package_release_contract import CONTRACTS
from selection_ci_qualification import REPOSITORY, SHA, positive_integer
from selection_owner_delivery import (
    RECEIPT, deliver_record, matches, require, trusted, unique_object,
)

TITLE = "Package intervention notification ledger"
BODY = (
    "<!-- t4t3z0r:package-intervention-ledger:v1 -->\n"
    "Durable owner-action notification claims and receipts. Do not delete."
)
MARKER = "<!-- t4t3z0r:package-intervention-alert:v1 -->"
API = f"https://api.github.com/repos/{REPOSITORY}"

ACTIONS = {
    "investigate_unsigned_validation": "Investigate failed unsigned validation",
    "approve_publication": "Review pending signing and publication approval",
    "approve_maintain": "Review pending package pool maintenance approval",
    "approve_restore": "Review pending repository restoration approval",
    "review_release_history": "Investigate blocked package release history",
    "investigate_controller_failure": "Investigate failed package validation controller",
}

PACKAGE_ACTIONS = {
    "investigate_unsigned_validation", "approve_publication",
    "review_release_history",
}

FINGERPRINT_ACTIONS = {
    "investigate_unsigned_validation",
    "review_release_history",
}

IDENTITY = {
    "repository", "run_id", "run_attempt", "revision",
    "package", "action", "fingerprint",
}

PLAN = (IDENTITY - {"fingerprint"}) | {
    "disposition", "url", "notification_authorized",
}


@dataclass(frozen=True)
class Ledger:
    number: int
    issue_id: int
    marker = MARKER

    def __post_init__(self):
        require(
            positive_integer(self.number)
            and positive_integer(self.issue_id),
            "Invalid ledger identity",
        )

    def snapshot(self, issue, number):
        require(
            isinstance(issue, dict)
            and number == self.number
            and issue.get("id") == self.issue_id
            and type(issue.get("id")) is int
            and issue.get("number") == self.number
            and type(issue.get("number")) is int
            and issue.get("url") == f"{API}/issues/{self.number}"
            and issue.get("repository_url") == API
            and "pull_request" not in issue
            and issue.get("state") == "open"
            and issue.get("title") == TITLE
            and issue.get("body") == BODY
            and isinstance(issue.get("user"), dict)
            and issue["user"].get("login") == "T4T3Z0R"
            and isinstance(issue.get("updated_at"), str)
            and type(issue.get("comments")) is int
            and 0 <= issue["comments"] <= 10000,
            "Unexpected intervention ledger identity",
        )

        return (
            issue["id"], issue["state"],
            issue["updated_at"], issue["comments"],
        )


def validate_identity(item):
    require(
        isinstance(item, dict)
        and set(item) == IDENTITY
        and item["repository"] == REPOSITORY
        and positive_integer(item["run_id"])
        and positive_integer(item["run_attempt"])
        and matches(SHA, item["revision"])
        and item["action"] in ACTIONS,
        "Invalid intervention identity",
    )

    kind = item["action"]

    require(
        (
            item["package"] in CONTRACTS
            if kind in PACKAGE_ACTIONS
            else item["package"] is None
        ),
        "Invalid intervention package",
    )

    if kind in FINGERPRINT_ACTIONS:
        target = item["fingerprint"]

        require(
            isinstance(target, str)
            and len(target) == 64
            and all(c in "0123456789abcdef" for c in target),
            "Invalid failure fingerprint",
        )
    else:
        require(
            item["fingerprint"] is None,
            "Unexpected fingerprint",
        )

    return item


def identity(plan):
    require(isinstance(plan, dict), "Invalid intervention plan")

    fields = PLAN | (
        {"fingerprint"}
        if plan.get("action") in FINGERPRINT_ACTIONS
        else set()
    )

    require(
        set(plan) == fields
        and plan["disposition"] == "new_action"
        and plan["notification_authorized"] is False,
        "Not an admitted intervention",
    )

    item = validate_identity({
        k: plan.get(k) for k in IDENTITY
    })

    require(
        plan["url"] == (
            f"https://github.com/{REPOSITORY}"
            f"/actions/runs/{item['run_id']}"
        ),
        "Invalid intervention URL",
    )

    return item


def key(item):
    return (
        item["run_id"],
        item["run_attempt"],
        item["action"],
    )


def record_body(plan, run_id, state, receipt=None):
    row = identity(plan)

    require(
        positive_integer(run_id)
        and state in ("claimed", "accepted"),
        "Invalid delivery record",
    )

    row.update(state=state, delivery_run_id=run_id)

    if state == "accepted":
        require(
            matches(RECEIPT, receipt),
            "Invalid acceptance receipt",
        )
        row["pushover_request"] = receipt
    else:
        require(receipt is None, "Unexpected receipt")

    return MARKER + "\n" + json.dumps(row, sort_keys=True)


def read_state(plan, comments):
    expected = identity(plan)

    require(
        isinstance(comments, list),
        "Incomplete ledger comments",
    )

    rows, seen = [], set()

    for comment in comments:
        if not trusted(comment):
            continue

        body = comment.get("body")

        if not isinstance(body, str) or MARKER not in body:
            continue

        number = comment.get("id")

        require(
            positive_integer(number)
            and number not in seen
            and body.startswith(MARKER + "\n")
            and body.count(MARKER) == 1,
            "Invalid intervention comment",
        )

        seen.add(number)

        row = json.loads(
            body[len(MARKER) + 1:],
            object_pairs_hook=unique_object,
        )

        require(
            isinstance(row, dict),
            "Invalid intervention record",
        )

        state = row.get("state")
        fields = IDENTITY | {"state", "delivery_run_id"}

        if state == "accepted":
            fields.add("pushover_request")

            require(
                matches(RECEIPT, row.get("pushover_request")),
                "Invalid receipt",
            )

        require(
            set(row) == fields
            and state in ("claimed", "accepted")
            and positive_integer(row["delivery_run_id"]),
            "Invalid ledger fields",
        )

        item = validate_identity({
            k: row[k] for k in IDENTITY
        })

        rows.append((
            number, item, state, row["delivery_run_id"],
        ))

    states = {}

    for number, item, state, writer in sorted(
        rows, key=lambda row: row[0]
    ):
        token = key(item)
        prior = states.get(token)

        if state == "claimed":
            require(
                prior is None,
                "Conflicting intervention claims",
            )

            states[token] = (
                item, "claimed", number, writer,
            )
        else:
            require(
                prior is not None
                and prior[0] == item
                and prior[1] == "claimed"
                and prior[3] == writer,
                "Unmatched intervention receipt",
            )

            states[token] = (
                item, "accepted", prior[2], writer,
            )

    current = states.get(key(expected))

    if current is None:
        return "new", None, None

    require(
        current[0] == expected,
        "Conflicting intervention identity",
    )

    return current[1:]


def same_action(old, fresh):
    return (
        fresh is not None
        and identity(old) == identity(fresh)
    )


def message(plan):
    item = identity(plan)
    title = ACTIONS[item["action"]]

    return {
        "title": "Package owner action required",
        "message": (
            f"{REPOSITORY}: "
            f"{item['package'] or 'repository operation'}\n"
            f"{title}.\n"
            f"Run {item['run_id']}, attempt {item['run_attempt']}\n"
            f"Revision: {item['revision']}\n"
            "Review the exact run before taking action."
        ),
        "url": plan["url"],
        "url_title": "Review workflow run",
    }


def deliver(plan, run_id, ledger, *, read, post, recheck, send):
    require(
        isinstance(ledger, Ledger),
        "Missing pinned ledger identity",
    )

    return deliver_record(
        plan, run_id,
        read=read, post=post, recheck=recheck, send=send,
        locate=lambda item: ledger.number,
        identity=identity,
        read_state=read_state,
        record_body=record_body,
        same_action=same_action,
        message=message,
    )
