"""Trusted-main source-selection notification reconciliation."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from candidate_approval_event import OWNER
from merged_selection_validation import collection
from fixed_recipe_selection import FIXED_PACKAGES
from selection_ci_qualification import (
    BRANCH, SHA, REPOSITORY, REPOSITORY_ID,
    WORKFLOW_ID, WORKFLOW_PATH,
    positive_integer, repository_matches,
)
from selection_notification_collect import (
    collect, endpoint, ref_sha, MANIFEST,
)
from selection_notification_io import (
    github_get, read_comments, post_comment,
    send_pushover,
)
from selection_owner_delivery import deliver, read_state
from selection_intervention import collect_problem

ROOT = Path(__file__).resolve().parents[2]

WORKFLOW = (
    ".github/workflows/notify-source-selection.yml"
)

CRON = "17,47 * * * *"

METADATA_USER = "selection-notifier"

METADATA_MODULES = (
    "fixed_recipe_metadata.py",
    "fixed_recipe_selection.py",
    "verify_source_contract.py",
    "resolve_candidate.py",
    "xfce_source.py",
    "mate_source.py",
)

SAFE_OUTCOMES = frozenset({
    "not_eligible",
    "ineligible",
    "eligible_dry_run",
    "already_delivered",
    "delivered",
})


def require(condition, message):
    if not condition:
        raise ValueError(message)


def admitted_context(env, event):
    """Validate trusted runner context; event data is never executable."""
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
        and int(run_id) > 0,
        "Untrusted workflow context",
    )

    require(isinstance(event, dict), "Invalid event")

    kind = env.get("GITHUB_EVENT_NAME")

    if kind == "schedule":
        require(
            event.get("schedule") == CRON,
            "Unexpected reconciliation schedule",
        )
        dry_run = False

    elif kind == "workflow_dispatch":
        require(
            env.get("GITHUB_ACTOR") == OWNER
            and env.get("GITHUB_TRIGGERING_ACTOR") == OWNER,
            "Manual notification requires owner",
        )

        inputs = event.get("inputs")

        require(
            isinstance(inputs, dict)
            and inputs.get("expected_revision") == revision
            and inputs.get("deliver") in (
                True, False, "true", "false"
            )
            and type(inputs.get("deliver")) in (bool, str),
            "Invalid manual notification inputs",
        )

        dry_run = inputs["deliver"] in (False, "false")

    elif kind == "workflow_run":
        run = event.get("workflow_run")

        require(
            event.get("action") == "completed"
            and repository_matches(event.get("repository"))
            and isinstance(run, dict)
            and run.get("workflow_id") == WORKFLOW_ID
            and run.get("path") == WORKFLOW_PATH
            and run.get("event") == "workflow_dispatch"
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and type(run.get("run_attempt")) is int
            and run["run_attempt"] == 1
            and repository_matches(run.get("repository"))
            and repository_matches(run.get("head_repository"))
            and isinstance(run.get("head_branch"), str)
            and BRANCH.fullmatch(run["head_branch"])
            and isinstance(run.get("head_sha"), str)
            and SHA.fullmatch(run["head_sha"]),
            "Unexpected CI completion event",
        )

        # This event is only a wake-up signal. The collector
        # independently verifies the actual CI run and live PR.
        dry_run = False

    else:
        raise ValueError("Unsupported notification trigger")

    return revision, int(run_id), dry_run


def open_candidates(read):
    """Complete open-PR inventory, including potential duplicates."""
    rows = collection(
        read,
        endpoint("pulls?state=open&sort=created&direction=asc"),
    )

    candidates = []

    for pr in rows:
        head = pr.get("head") or {}
        base = pr.get("base") or {}
        author = pr.get("user") or {}

        branch = head.get("ref")

        if not (
            isinstance(branch, str)
            and BRANCH.fullmatch(branch)
            and author.get("login") in (
                OWNER, "github-actions[bot]"
            )
            and repository_matches(head.get("repo"))
            and repository_matches(base.get("repo"))
            and base.get("ref") == "main"
        ):
            continue

        require(
            pr.get("state") == "open"
            and positive_integer(pr.get("number"))
            and isinstance(head.get("sha"), str)
            and SHA.fullmatch(head["sha"]),
            "Invalid source-selection PR inventory",
        )

        suffix = branch.removeprefix("source-selection/issue-")
        issue, package = suffix.split("-", 1)

        candidates.append({
            "id": pr["id"],
            "number": pr["number"],
            "issue": int(issue),
            "package": package,
            "head": head["sha"],
            "author": author["login"],
        })

    require(
        len({row["number"] for row in candidates})
        == len(candidates),
        "Duplicate PR numbers",
    )

    return candidates


def unique_candidate(target, candidates):
    matches = [
        row for row in candidates
        if row["issue"] == target["issue"]
        or row["package"] == target["package"]
    ]

    return len(matches) == 1 and matches[0] == target


def collision_group(target, inventory):
    return sorted(
        (
            row for row in inventory
            if row["issue"] == target["issue"]
            or row["package"] == target["package"]
        ),
        key=lambda row: row["number"],
    )


def sweep(
    revision, run_id, dry_run, *,
    read, collector, comments, post, send,
    duplicate_collector=None,
):
    """Reconcile actionable selections without trusting trigger data."""
    require(
        ref_sha(read, "main") == revision,
        "Production main advanced",
    )

    inventory = open_candidates(read)
    results = []

    for target in inventory:
        if target["author"] != "github-actions[bot]":
            continue

        number = target["number"]
        duplicate = not unique_candidate(target, inventory)

        def fresh():
            current = open_candidates(read)
            group = collision_group(target, current)

            if target not in group:
                return None

            # Never switch between merge-review and duplicate
            # notification authority within a delivery attempt.
            if (len(group) > 1) != duplicate:
                return None

            if duplicate:
                if duplicate_collector is None:
                    return None

                plan = duplicate_collector(number, revision)
            else:
                plan = collector(number, revision)

            if plan is None:
                return None

            require(
                (plan["action"] == "source_selection_duplicate")
                == duplicate,
                "Unexpected collision notification action",
            )

            # Reconstruct the group after potentially slow
            # collection, not just before it.
            after = collision_group(
                target, open_candidates(read)
            )

            if after != group:
                return None

            require(
                plan["pr_id"] == target["id"]
                and plan["pr_number"] == number
                and plan["issue_number"] == target["issue"]
                and plan["package"] == target["package"]
                and plan["head"] == target["head"]
                and plan["base"] == revision,
                "Collector identity differs from inventory",
            )

            return plan

        try:
            if duplicate and duplicate_collector is None:
                outcome = "ambiguous_selection"

            else:
                plan = fresh()

                if plan is None:
                    outcome = (
                        "ambiguous_selection"
                        if duplicate
                        else "not_eligible"
                    )

                elif dry_run:
                    state, _, _ = read_state(
                        plan, comments(number)
                    )

                    outcome = {
                        "new": "eligible_dry_run",
                        "claimed": "delivery_held",
                        "accepted": "already_delivered",
                    }[state]

                else:
                    outcome = deliver(
                        plan, run_id,
                        read=comments,
                        post=post,
                        recheck=fresh,
                        send=send,
                    )

            results.append({
                "pr_number": number,
                "head": target["head"],
                "outcome": outcome,
            })

        except Exception as exc:
            # Do not emit exception messages, command arguments,
            # remote response bodies or environment contents.
            results.append({
                "pr_number": number,
                "head": target["head"],
                "outcome": "collection_error",
                "error_type": type(exc).__name__,
            })

    require(
        ref_sha(read, "main") == revision,
        "Production main advanced during reconciliation",
    )

    return {
        "revision": revision,
        "run_id": run_id,
        "dry_run": dry_run,
        "results": results,
        "successful": all(
            row["outcome"] in SAFE_OUTCOMES
            for row in results
        ),
    }


class NativeMetadata:
    """Reuse the production metadata resolver without credentials."""

    def __init__(self, root, scratch):
        self.root = Path(root)
        self.scratch = Path(scratch)

        require(os.geteuid() == 0, "Expected container root")

        # Root-owned input directory, readable but not writable
        # by the dedicated metadata-resolution user.
        self.scratch.chmod(0o711)
        self.inputs = self.scratch / "metadata-input"
        self.inputs.mkdir(mode=0o755)
        self.inputs.chmod(0o755)

        for name in METADATA_MODULES:
            source = (
                self.root / "scripts/package-pipeline" / name
            )

            require(
                source.is_file() and not source.is_symlink(),
                "Invalid trusted metadata module",
            )

            destination = self.inputs / name
            shutil.copyfile(source, destination)
            destination.chmod(0o644)

        self.manifest = self.inputs / "manifest.json"

        shutil.copyfile(
            self.root / MANIFEST, self.manifest
        )

        self.manifest.chmod(0o644)

        self.registry = json.loads(
            self.manifest.read_text()
        )

    def __call__(self, package, candidate, config):
        require(
            package in FIXED_PACKAGES
            and self.registry["packages"][package] == config,
            "Metadata request differs from trusted registry",
        )

        response = subprocess.run(
            [
                "runuser", "-u", METADATA_USER, "--",
                "env", "-i",
                f"HOME=/home/{METADATA_USER}",
                f"USER={METADATA_USER}",
                f"LOGNAME={METADATA_USER}",
                "PATH=/usr/bin:/bin",
                "LANG=C.UTF-8",
                "PYTHONDONTWRITEBYTECODE=1",
                "PYTHONNOUSERSITE=1",
                "GIT_TERMINAL_PROMPT=0",
                "python3",
                str(self.inputs / "fixed_recipe_metadata.py"),
                "--package", package,
                "--candidate", candidate,
                "--manifest", str(self.manifest),
            ],
            cwd=f"/home/{METADATA_USER}",
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
            capture_output=True,
            check=True,
            timeout=1000,
        )

        require(
            0 < len(response.stdout) <= 65536,
            "Invalid metadata response size",
        )

        result = json.loads(response.stdout)

        require(
            isinstance(result, dict)
            and result.get("package") == package
            and result.get("candidate") == candidate,
            "Unexpected metadata result",
        )

        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    # Remove delivery secrets from inherited subprocess environments.
    app_token = os.environ.pop("PUSHOVER_APP_TOKEN", "")
    user_key = os.environ.pop("PUSHOVER_USER_KEY", "")

    try:
        env = os.environ.copy()

        event = json.loads(
            Path(env["GITHUB_EVENT_PATH"]).read_text()
        )

        revision, run_id, dry_run = admitted_context(
            env, event
        )

        checkout = subprocess.check_output(
            [
                "git", "-C", str(ROOT),
                "-c", f"safe.directory={ROOT}",
                "rev-parse", "HEAD",
            ],
            text=True,
            timeout=10,
        ).strip()

        require(
            checkout == revision,
            "Trusted checkout revision mismatch",
        )

        require(
            dry_run or bool(app_token and user_key),
            "Missing notification credentials",
        )

        def authorize():
            return (
                admitted_context(env, event)
                == (revision, run_id, False)
                and ref_sha(github_get, "main") == revision
            )

        with tempfile.TemporaryDirectory(
            prefix="selection-notification-"
        ) as scratch:
            resolver = NativeMetadata(ROOT, scratch)

            result = sweep(
                revision, run_id, dry_run,
                read=github_get,
                collector=lambda number, base: (
                    collect_problem(number, base)
                    or collect(number, base, metadata=resolver)
                ),
                duplicate_collector=lambda number, base: collect_problem(
                    number, base, duplicate=True
                ),
                comments=read_comments,
                post=lambda number, body: post_comment(
                    number, body,
                    authorize=authorize,
                ),
                send=lambda payload: send_pushover(
                    payload,
                    authorize=authorize,
                    app_token=app_token,
                    user_key=user_key,
                ),
            )

    except Exception as exc:
        result = {
            "successful": False,
            "outcome": "controller_error",
            "error_type": type(exc).__name__,
        }

    output = json.dumps(result, indent=2, sort_keys=True)

    args.output.write_text(output + "\n")

    print(output)

    return 0 if result["successful"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
