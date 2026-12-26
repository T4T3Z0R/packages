"""Durable, exact-head owner alert state; no direct network operations."""

import json
import re

from selection_ci_qualification import (
    REPOSITORY, SHA, positive_integer,
)

MARKER = "<!-- t4t3z0r:selection-owner-alert:v1 -->"
BOT = "github-actions[bot]"
ACTION = "source_selection_merge_review"

INTERVENTIONS = {
    "source_selection_duplicate":
        "Competing open source-selection PRs exist for this package or issue.",
    "source_selection_candidate_changed":
        "Verified upstream discovery no longer supports this approved selection.",
    "source_selection_stale_base":
        "Selection branch is no longer based on current main.",
    "source_selection_conflict":
        "Selection PR has a merge conflict.",
    "source_selection_ci_failed":
        "Latest guarded native CI failed for this exact head.",
}

ACTIONS = frozenset({ACTION, *INTERVENTIONS})
SOURCE = re.compile(r"[A-Za-z0-9._+-]{1,100}\Z")
PACKAGE = re.compile(r"[a-z0-9-]{1,100}\Z")
RECEIPT = re.compile(r"[A-Za-z0-9-]{1,100}\Z")
KEYS = ("action", "repository", "pr_id", "pr_number", "head")
PLAN_FIELDS = set(KEYS) | {
    "issue_number", "package", "selected", "candidate",
    "base", "ci_run_id", "draft",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def identity(plan):
    require(isinstance(plan, dict) and set(plan) == PLAN_FIELDS,
            "Invalid alert plan")
    require(plan["action"] in ACTIONS and plan["repository"] == REPOSITORY,
            "Invalid alert scope")
    require(all(positive_integer(plan[k]) for k in (
        "pr_id", "pr_number", "issue_number"
    )), "Invalid alert identity")
    if plan["action"] in (ACTION, "source_selection_ci_failed"):
        require(positive_integer(plan["ci_run_id"]), "Invalid CI identity")
    else:
        require(plan["ci_run_id"] is None, "Unexpected CI identity")
    require(matches(SHA, plan["head"]) and matches(SHA, plan["base"])
            and plan["head"] != plan["base"], "Invalid alert revisions")
    require(matches(PACKAGE, plan["package"])
            and matches(SOURCE, plan["selected"])
            and matches(SOURCE, plan["candidate"])
            and plan["selected"] != plan["candidate"]
            and type(plan["draft"]) is bool, "Invalid alert details")
    return {k: plan[k] for k in KEYS}


def trusted(comment):
    author = comment.get("user") if isinstance(comment, dict) else None
    return isinstance(author, dict) and author.get("login") == BOT


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def record_body(plan, run_id, state, receipt=None):
    record = identity(plan)
    require(positive_integer(run_id), "Invalid delivery run")
    require(state in ("claimed", "accepted"), "Invalid delivery state")
    record.update(state=state, run_id=run_id)
    if state == "accepted":
        require(matches(RECEIPT, receipt), "Invalid delivery receipt")
        record["pushover_request"] = receipt
    else:
        require(receipt is None, "Unexpected receipt")
    return MARKER + "\n" + json.dumps(record, sort_keys=True)


def read_state(plan, comments):
    key = identity(plan)
    require(isinstance(comments, list), "Incomplete comment history")
    prefix = MARKER + "\n"
    records = []
    seen = set()

    for comment in comments:
        if not trusted(comment):
            continue
        body = comment.get("body")
        if not isinstance(body, str) or MARKER not in body:
            continue
        number = comment.get("id")
        require(positive_integer(number) and number not in seen,
                "Invalid comment identity")
        seen.add(number)
        require(body.startswith(prefix) and body.count(MARKER) == 1,
                "Malformed alert marker")
        record = json.loads(body[len(prefix):], object_pairs_hook=unique_object)
        require(isinstance(record, dict), "Malformed alert record")
        state = record.get("state")
        fields = set(KEYS) | {"state", "run_id"}
        require(state in ("claimed", "accepted"), "Invalid alert state")
        if state == "accepted":
            fields.add("pushover_request")
            require(matches(RECEIPT, record.get("pushover_request")),
                    "Invalid receipt")
        require(set(record) == fields, "Unexpected alert fields")
        require(record["action"] in ACTIONS
                and all(record[k] == key[k] for k in KEYS
                        if k not in ("head", "action"))
                and all(positive_integer(record[k]) for k in ("pr_id", "pr_number"))
                and matches(SHA, record["head"])
                and positive_integer(record["run_id"]),
                "Mismatched alert identity")
        records.append((number, record))

    heads = {}
    for number, record in sorted(records):
        head = (record["action"], record["head"])
        if record["state"] == "claimed":
            require(head not in heads, "Conflicting delivery claims")
            heads[head] = ("claimed", number, record["run_id"])
        else:
            prior = heads.get(head)
            require(prior is not None and prior[0] == "claimed"
                    and prior[2] == record["run_id"], "Unmatched receipt")
            heads[head] = ("accepted", prior[1], prior[2])

    return heads.get(
        (key["action"], key["head"]), ("new", None, None)
    )


def confirm_post(comment, body):
    require(trusted(comment) and positive_integer(comment.get("id"))
            and comment.get("body") == body, "Unconfirmed comment write")
    return comment["id"]


def same_action(old, fresh):
    identity(old)
    if fresh is None:
        return False
    identity(fresh)
    mutable = {"draft", "ci_run_id"}
    return all(old[k] == fresh[k] for k in PLAN_FIELDS - mutable)


def message(plan):
    identity(plan)

    if plan["action"] in INTERVENTIONS:
        url = f"https://github.com/{REPOSITORY}"

        lines = [
            f"{REPOSITORY}: {plan['package']}",
            f"{plan['selected']} -> {plan['candidate']}",
            INTERVENTIONS[plan["action"]],
            f"Head: {plan['head']}",
            "Investigate and requalify. Do not merge on this notice.",
        ]

        if plan["ci_run_id"] is not None:
            lines.append(
                f"Native CI: {url}/actions/runs/{plan['ci_run_id']}"
            )

        return {
            "title": "Package selection intervention required",
            "message": "\n".join(lines),
            "url": f"{url}/pull/{plan['pr_number']}",
            "url_title": "Review affected source-selection PR",
        }
    action = ("Review, mark ready, and merge using a merge commit."
              if plan["draft"] else "Review and merge using a merge commit.")
    url = f"https://github.com/{REPOSITORY}"
    return {
        "title": "Package source-selection review required",
        "message": (
            f"{REPOSITORY}: {plan['package']}\n"
            f"{plan['selected']} -> {plan['candidate']}\n"
            f"Qualified head: {plan['head']}\n"
            f"{action}\n"
            f"Native CI: {url}/actions/runs/{plan['ci_run_id']}"
        ),
        "url": f"{url}/pull/{plan['pr_number']}",
        "url_title": "Open qualified source-selection PR",
    }


def deliver(plan, run_id, *, read, post, recheck, send):
    """Deliver one source-selection notification."""
    return deliver_record(
        plan, run_id, read=read, post=post, recheck=recheck, send=send,
        locate=lambda item: item["pr_number"], identity=identity,
        read_state=read_state, record_body=record_body,
        same_action=same_action, message=message,
    )


def deliver_record(plan, run_id, *, read, post, recheck, send,
                   locate, identity, read_state, record_body,
                   same_action, message):
    """One attempt, using injected trusted adapters.

    Caller must serialize all writers and provide complete comment
    history and independently refreshed eligibility. No automatic retry
    is permitted after a durable claim for this PR/head.
    """
    outcome = "invalid_plan"
    try:
        identity(plan)
        require(positive_integer(run_id), "Invalid delivery run")
        number = locate(plan)
        require(positive_integer(number), "Invalid ledger destination")

        outcome = "history_unavailable"
        state, _, _ = read_state(plan, read(number))
        if state == "accepted":
            return "already_delivered"
        if state == "claimed":
            return "delivery_held"

        outcome = "eligibility_unconfirmed"
        fresh = recheck()
        if not same_action(plan, fresh):
            return "ineligible"

        outcome = "claim_unconfirmed"
        body = record_body(fresh, run_id, "claimed")
        claim = confirm_post(post(number, body), body)
        require(read_state(fresh, read(number)) == ("claimed", claim, run_id),
                "Claim not uniquely confirmed")

        outcome = "eligibility_unconfirmed_after_claim"
        final = recheck()
        if not same_action(fresh, final):
            return "eligibility_changed_after_claim"

        outcome = "delivery_unconfirmed"
        receipt = send(message(final))
        require(matches(RECEIPT, receipt), "Invalid Pushover receipt")

        outcome = "receipt_unconfirmed"
        body = record_body(final, run_id, "accepted", receipt)
        confirm_post(post(number, body), body)
        require(read_state(final, read(number)) == ("accepted", claim, run_id),
                "Receipt not confirmed")

        return "delivered"
    except Exception:
        # Adapters may fail in different ways. Never echo exception text
        # which might contain credentials or a raw response.
        return outcome
