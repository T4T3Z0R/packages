"""Read-only reconciliation and explicitly enabled intervention delivery."""

import argparse
import json
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from github_validation_history import HistoryBudget, fetch_pages
from package_release_contract import CONTRACTS
from package_intervention_plan import inspect, FAILURES
from package_intervention_admission import (
    ACTIVE, PUBLISHERS, OPERATIONS, collect, run_identity,
)
from package_intervention_delivery import (
    Ledger, deliver, identity, read_state, same_action,
)
from release_approval_policy import verify as verify_policy
from package_operational_alerts import controller_failure
from selection_notification_collect import endpoint, ref_sha
from selection_notification_io import (
    read_comments, post_comment, send_pushover,
)
from selection_ci_qualification import (
    REPOSITORY, REPOSITORY_ID, SHA,
    positive_integer, repository_matches,
)

ROOT = Path(__file__).resolve().parents[2]

WORKFLOW = ".github/workflows/notify-package-intervention.yml"
CONFIG = ".github/config/package-intervention-notifications.json"
CRON = "10,40 * * * *"
OWNER = "T4T3Z0R"

SAFE_DELIVERY = {
    "delivered", "already_delivered",
    "eligible_dry_run", "eligible_unconfigured",
    "ineligible",
}

HOLD_DISPOSITIONS = {
    "stale_pending_operation",
    "approval_delivery_unconfirmed",
    "existing_or_unconfirmed_failure_coverage",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def timestamp(value):
    require(isinstance(value, str), "Missing UTC timestamp")

    parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")

    require(
        parsed.strftime("%Y-%m-%dT%H:%M:%SZ") == value,
        "Noncanonical UTC timestamp",
    )

    return parsed


@dataclass(frozen=True)
class Activation:
    enabled: bool
    cutoff: object
    ledger: object
    historical: frozenset


def activation(data):
    require(
        isinstance(data, dict)
        and set(data) == {
            "schema_version", "enabled",
            "activation_after", "ledger",
            "historical_attempts",
        }
        and type(data["schema_version"]) is int
        and data["schema_version"] == 1
        and type(data["enabled"]) is bool,
        "Invalid intervention activation configuration",
    )

    rows = data["historical_attempts"]

    require(
        isinstance(rows, list) and len(rows) <= 100,
        "Invalid historical inclusion inventory",
    )

    historical = set()

    for row in rows:
        require(
            isinstance(row, dict)
            and set(row) == {"run_id", "run_attempt"}
            and positive_integer(row["run_id"])
            and positive_integer(row["run_attempt"]),
            "Invalid historical attempt identity",
        )

        item = (row["run_id"], row["run_attempt"])

        require(
            item not in historical,
            "Duplicate historical attempt",
        )

        historical.add(item)

    if not data["enabled"]:
        require(
            data["activation_after"] is None
            and data["ledger"] is None
            and not historical,
            "Disabled configuration must not grant delivery authority",
        )

        return Activation(False, None, None, frozenset())

    cutoff = timestamp(data["activation_after"])
    ledger = data["ledger"]

    require(
        isinstance(ledger, dict)
        and set(ledger) == {"number", "issue_id"},
        "Missing pinned intervention ledger",
    )

    return Activation(
        True, cutoff,
        Ledger(ledger["number"], ledger["issue_id"]),
        frozenset(historical),
    )


def history_allowed(run, policy):
    """The age restriction applies to completed failures, not approvals."""

    if not policy.enabled:
        return True

    require(
        positive_integer(run["id"])
        and positive_integer(run["run_attempt"]),
        "Invalid historical run identity",
    )

    if (run["id"], run["run_attempt"]) in policy.historical:
        return True

    created = timestamp(run["created_at"])
    started = run.get("run_started_at")

    if started is not None:
        started = timestamp(started)

        require(
            started >= created,
            "Invalid workflow attempt chronology",
        )

        return started >= policy.cutoff

    return created >= policy.cutoff


def admitted_context(env, event):
    revision = env.get("GITHUB_SHA", "")
    run_id = env.get("GITHUB_RUN_ID", "")

    require(
        env.get("GITHUB_ACTIONS") == "true"
        and env.get("GITHUB_REPOSITORY") == REPOSITORY
        and env.get("GITHUB_REPOSITORY_ID") == str(REPOSITORY_ID)
        and env.get("GITHUB_REF") == "refs/heads/main"
        and env.get("GITHUB_RUN_ATTEMPT") == "1"
        and SHA.fullmatch(revision)
        and env.get("GITHUB_WORKFLOW_SHA") == revision
        and env.get("GITHUB_WORKFLOW_REF") == (
            f"{REPOSITORY}/{WORKFLOW}@refs/heads/main"
        )
        and run_id.isascii()
        and run_id.isdecimal()
        and int(run_id) > 0
        and isinstance(event, dict),
        "Untrusted intervention workflow context",
    )

    kind = env.get("GITHUB_EVENT_NAME")

    if kind == "schedule":
        require(
            event.get("schedule") == CRON,
            "Unexpected schedule",
        )

        return revision, int(run_id), True

    require(
        kind == "workflow_dispatch"
        and env.get("GITHUB_ACTOR") == OWNER
        and env.get("GITHUB_TRIGGERING_ACTOR") == OWNER,
        "Unexpected manual notification authority",
    )

    inputs = event.get("inputs")

    require(
        isinstance(inputs, dict)
        and inputs.get("expected_revision") == revision
        and type(inputs.get("deliver")) in (bool, str)
        and inputs["deliver"] in (
            True, False, "true", "false"
        ),
        "Invalid manual notification inputs",
    )

    return (
        revision,
        int(run_id),
        inputs["deliver"] in (True, "true"),
    )


def inventory(read):
    """Complete production-run inventory for supported workflow families."""

    rows = []
    seen = set()

    for path in sorted(PUBLISHERS.keys() | OPERATIONS.keys()):
        filename = path.rsplit("/", 1)[1]

        records = fetch_pages(
            read,
            endpoint(
                f"actions/workflows/{filename}/runs"
                "?event=workflow_dispatch&branch=main"
            ),
            "workflow_runs",
            max_pages=10,
        )

        for row in records:
            require(
                positive_integer(row.get("id"))
                and row["id"] not in seen
                and row.get("path") == path
                and row.get("head_branch") == "main"
                and row.get("event") == "workflow_dispatch"
                and repository_matches(row.get("repository"))
                and repository_matches(row.get("head_repository"))
                and row.get("status") in ACTIVE | {"completed"},
                "Unexpected production run inventory",
            )

            seen.add(row["id"])
            rows.append(row)

    return rows


def action_candidate(result):
    if result.get("disposition") == "new_action":
        identity(result)
        return result

    return None


def discover(
    root, revision, policy, *,
    read, list_runs=inventory,
    inspector=inspect, collector=collect,
    controller_collector=controller_failure,
):
    """Collect initial plans. No writes are permitted during discovery."""

    require(
        ref_sha(read, "main") == revision,
        "Production main advanced",
    )

    # Check the actual protected environment even with no pending
    # operations, so missing API authority is observable.
    verify_policy(read)

    rows = list_runs(read)
    observations = []
    plans = []
    inspect_packages = set()

    if not policy.enabled:
        # Initial activation inventory includes every family,
        # including unresolved historical review decisions.
        inspect_packages.update(CONTRACTS)

    for row in rows:
        path = row["path"]

        if row["status"] in ACTIVE:
            run_identity(row)

            result = collector(
                read, row["id"], revision
            )

            observations.append(result)

            item = action_candidate(result)

            if item is not None:
                plans.append(item)

        elif (
            path in PUBLISHERS
            and history_allowed(row, policy)
        ):
            inspect_packages.add(PUBLISHERS[path])

    for package in sorted(inspect_packages):
        snapshot = inspector(
            root, revision, package, api=read
        )

        plan = snapshot["plan"]

        require(
            plan["package"] == package
            and plan["notification_authorized"] is False,
            "Unexpected release-state observation",
        )

        observations.append(plan)

        for potential in plan["potential_actions"]:
            # Routine unsigned success does not establish
            # outstanding owner release intent.
            if potential["action"] not in (
                "investigate_unsigned_validation",
                "review_release_history",
            ):
                continue

            run_id = potential["run_id"]

            current = read(endpoint(f"actions/runs/{run_id}"))

            require(
                current["id"] == run_id,
                "Unexpected failure run identity",
            )

            run_identity(current)

            if potential["action"] == "review_release_history":
                potential = potential | {
                    "run_attempt": current["run_attempt"],
                    "revision": current["head_sha"],
                }

            if (
                current["run_attempt"] != potential["run_attempt"]
                or not history_allowed(current, policy)
            ):
                continue

            result = collector(
                read, run_id, revision,
                failure_plan=potential,
            )

            observations.append(result)

            item = action_candidate(result)

            if item is not None:
                plans.append(item)

    failure = controller_collector(
        read, revision,
        allowed=lambda run: history_allowed(run, policy),
    )

    if failure is not None:
        observations.append(failure)
        plans.append(failure)

    keys = [
        (p["run_id"], p["run_attempt"], p["action"])
        for p in plans
    ]

    require(
        len(keys) == len(set(keys)),
        "Duplicate intervention plans",
    )

    require(
        ref_sha(read, "main") == revision,
        "Production main advanced during discovery",
    )

    return observations, plans


def refresh(
    root, revision, policy, old, *,
    read, inspector=inspect, collector=collect,
):
    """Independently reconstruct an intervention immediately before use."""

    identity(old)

    require(
        ref_sha(read, "main") == revision,
        "Production main advanced",
    )

    if old["action"] == "investigate_controller_failure":
        current = controller_failure(
            read, revision,
            allowed=lambda run: history_allowed(run, policy),
        )

        return current if same_action(old, current) else None

    run_id = old["run_id"]

    current = read(endpoint(f"actions/runs/{run_id}"))

    run_identity(current)

    require(
        current["id"] == run_id,
        "Unexpected workflow run identity",
    )

    if (
        current["run_attempt"] != old["run_attempt"]
        or current["head_sha"] != old["revision"]
    ):
        return None

    potential = None

    if old["action"] in (
        "investigate_unsigned_validation",
        "review_release_history",
    ):
        if not history_allowed(current, policy):
            return None

        snapshot = inspector(
            root, revision, old["package"], api=read
        )

        matches = [
            item
            for item in snapshot["plan"]["potential_actions"]
            if item["action"] == old["action"]
            and item["run_id"] == run_id
            and item.get("run_attempt", old["run_attempt"]) == old["run_attempt"]
            and item.get("revision", old["revision"]) == old["revision"]
            and item["fingerprint"] == old["fingerprint"]
        ]

        if len(matches) != 1:
            return None

        potential = matches[0] | {
            "run_attempt": old["run_attempt"],
            "revision": old["revision"],
        }

    result = collector(
        read, run_id, revision,
        failure_plan=potential,
    )

    item = action_candidate(result)

    require(
        ref_sha(read, "main") == revision,
        "Production main advanced during recheck",
    )

    if not same_action(old, item):
        return None

    return item


def reconcile(
    root, revision, run_id, policy, deliver_requested, *,
    read, comments, post, send,
    discoverer=discover, refresher=refresh,
):
    """Serialized caller; never grant delivery when activation is disabled."""

    require(
        type(deliver_requested) is bool,
        "Invalid delivery request",
    )

    require(
        not deliver_requested or policy.enabled,
        "Intervention delivery has not been activated",
    )

    observations, plans = discoverer(
        root, revision, policy, read=read
    )

    results = []

    if policy.enabled:
        # Verify the pinned issue even during an empty reconciliation.
        policy.ledger.snapshot(
            read(endpoint(f"issues/{policy.ledger.number}")),
            policy.ledger.number,
        )

    for plan in plans:
        def fresh():
            return refresher(
                root, revision, policy, plan, read=read
            )

        try:
            current = fresh()

            if not same_action(plan, current):
                outcome = "ineligible"

            elif not policy.enabled:
                outcome = "eligible_unconfigured"

            elif not deliver_requested:
                state, _, _ = read_state(
                    current,
                    comments(policy.ledger.number),
                )

                outcome = {
                    "new": "eligible_dry_run",
                    "claimed": "delivery_held",
                    "accepted": "already_delivered",
                }[state]

            else:
                outcome = deliver(
                    current, run_id, policy.ledger,
                    read=comments,
                    post=post,
                    recheck=fresh,
                    send=send,
                )

            result = {
                "run_id": plan["run_id"],
                "run_attempt": plan["run_attempt"],
                "action": plan["action"],
                "outcome": outcome,
            }

        except Exception as exc:
            result = {
                "run_id": plan["run_id"],
                "run_attempt": plan["run_attempt"],
                "action": plan["action"],
                "outcome": "reconciliation_error",
                "error_type": type(exc).__name__,
            }

        results.append(result)

    require(
        ref_sha(read, "main") == revision,
        "Production main advanced during reconciliation",
    )

    holds = [
        item for item in observations
        if item.get("disposition") in HOLD_DISPOSITIONS
    ]

    return {
        "revision": revision,
        "activation_enabled": policy.enabled,
        "delivery_enabled": deliver_requested,
        "observations": observations,
        "plans": plans,
        "holds": holds,
        "results": results,
        "successful": (
            not holds
            and all(
                row["outcome"] in SAFE_DELIVERY
                for row in results
            )
        ),
    }


def load_policy():
    return activation(
        json.loads((ROOT / CONFIG).read_text())
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check-config", action="store_true")
    args = parser.parse_args()

    if args.check_config:
        print("true" if load_policy().enabled else "false")
        return 0

    if args.output is None:
        parser.error("--output is required")

    app_token = os.environ.pop("PUSHOVER_APP_TOKEN", "")
    user_key = os.environ.pop("PUSHOVER_USER_KEY", "")

    try:
        env = os.environ.copy()

        event = json.loads(
            Path(env["GITHUB_EVENT_PATH"]).read_text()
        )

        revision, run_id, requested = admitted_context(
            env, event
        )

        head = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            text=True, timeout=10,
        ).strip()

        require(
            head == revision,
            "Trusted checkout revision mismatch",
        )

        policy = load_policy()

        require(
            not requested or policy.enabled,
            "Intervention delivery is disabled",
        )

        require(
            not requested or bool(app_token and user_key),
            "Notification credentials unavailable",
        )

        read = HistoryBudget(
            max_requests=300,
            seconds=900,
        )

        def authorize():
            if not (
                requested
                and policy.enabled
                and admitted_context(env, event)
                == (revision, run_id, True)
                and load_policy() == policy
                and ref_sha(read, "main") == revision
            ):
                return False

            policy.ledger.snapshot(
                read(endpoint(
                    f"issues/{policy.ledger.number}"
                )),
                policy.ledger.number,
            )

            return True

        result = reconcile(
            ROOT, revision, run_id, policy, requested,
            read=read,
            comments=lambda number: read_comments(
                number, read=read,
                ledger=policy.ledger,
            ),
            post=lambda number, body: post_comment(
                number, body,
                authorize=authorize,
                ledger=policy.ledger,
                read=read,
            ),
            send=lambda payload: send_pushover(
                payload,
                authorize=authorize,
                app_token=app_token,
                user_key=user_key,
                run_alert=True,
            ),
        )

        result["api_requests"] = read.requests

    except Exception as exc:
        result = {
            "successful": False,
            "outcome": "controller_error",
            "error_type": type(exc).__name__,
        }

    output = json.dumps(
        result, indent=2, sort_keys=True
    )

    args.output.write_text(output + "\n")

    print(output)

    return 0 if result["successful"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
