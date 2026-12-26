import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from selection_notification_controller import (
    CRON, WORKFLOW, admitted_context,
    endpoint, open_candidates, sweep,
)

from selection_ci_qualification import (
    REPOSITORY, REPOSITORY_ID,
    WORKFLOW_ID, WORKFLOW_PATH,
)

from test_selection_owner_delivery import (
    Harness, fixture,
)

BASE = "a" * 40
HEAD = "b" * 40


def repository():
    return {
        "id": REPOSITORY_ID,
        "full_name": REPOSITORY,
    }


def context():
    return {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": BASE,
        "GITHUB_WORKFLOW_SHA": BASE,
        "GITHUB_WORKFLOW_REF": (
            f"{REPOSITORY}/{WORKFLOW}@refs/heads/main"
        ),
        "GITHUB_RUN_ID": "1000",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_ACTOR": "T4T3Z0R",
        "GITHUB_TRIGGERING_ACTOR": "T4T3Z0R",
    }


def manual(deliver=False):
    return {
        "inputs": {
            "expected_revision": BASE,
            "deliver": deliver,
        },
    }


def completed_event():
    return {
        "action": "completed",
        "repository": repository(),
        "workflow_run": {
            "workflow_id": WORKFLOW_ID,
            "path": WORKFLOW_PATH,
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "success",
            "run_attempt": 1,
            "head_branch": "source-selection/issue-72-yazi",
            "head_sha": HEAD,
            "repository": repository(),
            "head_repository": repository(),
        },
    }


def pull():
    return {
        "id": 100,
        "number": 74,
        "state": "open",
        "user": {"login": "github-actions[bot]"},
        "head": {
            "ref": "source-selection/issue-72-yazi",
            "sha": HEAD,
            "repo": repository(),
        },
        "base": {
            "ref": "main",
            "sha": BASE,
            "repo": repository(),
        },
    }


class ContextTests(unittest.TestCase):
    def test_manual_read_only_default(self):
        for value in (False, "false"):
            self.assertEqual(
                admitted_context(context(), manual(value)),
                (BASE, 1000, True),
            )

    def test_explicit_manual_delivery(self):
        for value in (True, "true"):
            self.assertEqual(
                admitted_context(context(), manual(value)),
                (BASE, 1000, False),
            )

    def test_manual_requires_exact_revision(self):
        event = manual()
        event["inputs"]["expected_revision"] = HEAD

        with self.assertRaises(ValueError):
            admitted_context(context(), event)

    def test_untrusted_contexts_rejected(self):
        mutations = {
            "GITHUB_ACTIONS": "false",
            "GITHUB_REPOSITORY": "external/packages",
            "GITHUB_REPOSITORY_ID": "999",
            "GITHUB_REF": "refs/heads/custom",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_WORKFLOW_SHA": HEAD,
            "GITHUB_WORKFLOW_REF": "untrusted-workflow",
            "GITHUB_RUN_ID": "0",
            "GITHUB_ACTOR": "external-user",
            "GITHUB_TRIGGERING_ACTOR": "external-user",
        }

        for field, value in mutations.items():
            with self.subTest(field=field):
                env = context()
                env[field] = value

                with self.assertRaises(ValueError):
                    admitted_context(env, manual())

    def test_schedule(self):
        env = context()
        env["GITHUB_EVENT_NAME"] = "schedule"

        self.assertEqual(
            admitted_context(env, {"schedule": CRON}),
            (BASE, 1000, False),
        )

        with self.assertRaises(ValueError):
            admitted_context(env, {"schedule": "* * * * *"})

    def test_ci_completion(self):
        env = context()
        env["GITHUB_EVENT_NAME"] = "workflow_run"

        self.assertEqual(
            admitted_context(env, completed_event()),
            (BASE, 1000, False),
        )

    def test_untrusted_ci_completion(self):
        env = context()
        env["GITHUB_EVENT_NAME"] = "workflow_run"

        mutations = {
            "workflow_id": 999,
            "path": ".github/workflows/other.yml",
            "event": "pull_request",
            "conclusion": "failure",
            "run_attempt": 2,
            "head_branch": "main",
            "head_repository": {"id": 999},
        }

        for field, value in mutations.items():
            with self.subTest(field=field):
                event = completed_event()
                event["workflow_run"][field] = value

                with self.assertRaises(ValueError):
                    admitted_context(env, event)


class SweepTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.rows = [pull()]

        self.collector = Mock(return_value=fixture())

        self.post = Mock(side_effect=self.h.persist)
        self.send = Mock(side_effect=self.h.accept)

    def read(self, target):
        if target == endpoint("git/ref/heads/main"):
            return {
                "ref": "refs/heads/main",
                "object": {"type": "commit", "sha": BASE},
            }

        if target.startswith(endpoint("pulls?state=open&")):
            return copy.deepcopy(self.rows)

        raise AssertionError(target)

    def sweep(self, dry_run=False, **kwargs):
        return sweep(
            BASE, 1000, dry_run,
            read=self.read,
            collector=self.collector,
            comments=self.h.read,
            post=self.post,
            send=self.send,
            **kwargs,
        )

    def test_empty_inventory(self):
        self.rows = []

        result = self.sweep()

        self.assertTrue(result["successful"])
        self.assertEqual(result["results"], [])

        self.collector.assert_not_called()
        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_dry_run_does_not_write(self):
        result = self.sweep(True)

        self.assertTrue(result["successful"])
        self.assertEqual(
            result["results"][0]["outcome"],
            "eligible_dry_run",
        )

        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_delivery_and_reconciliation(self):
        first = self.sweep()
        second = self.sweep()

        self.assertTrue(first["successful"])
        self.assertTrue(second["successful"])

        self.assertEqual(
            first["results"][0]["outcome"], "delivered"
        )
        self.assertEqual(
            second["results"][0]["outcome"],
            "already_delivered",
        )

        self.assertEqual(self.post.call_count, 2)
        self.send.assert_called_once()

    def test_duplicate_package_blocks_delivery(self):
        duplicate = pull()

        duplicate["id"] = 101
        duplicate["number"] = 75
        duplicate["head"]["ref"] = (
            "source-selection/issue-73-yazi"
        )

        self.rows.append(duplicate)

        result = self.sweep()

        self.assertFalse(result["successful"])
        self.assertEqual(
            [row["outcome"] for row in result["results"]],
            ["ambiguous_selection", "ambiguous_selection"],
        )

        self.collector.assert_not_called()
        self.send.assert_not_called()

    def test_owner_duplicate_also_blocks_bot_pr(self):
        duplicate = pull()

        duplicate["id"] = 101
        duplicate["number"] = 75
        duplicate["user"]["login"] = "T4T3Z0R"

        self.rows.append(duplicate)

        result = self.sweep()

        self.assertFalse(result["successful"])
        self.send.assert_not_called()

    def competing_owner_pr(self):
        duplicate = pull()

        duplicate["id"] = 101
        duplicate["number"] = 75
        duplicate["user"]["login"] = "T4T3Z0R"

        self.rows.append(duplicate)

    def duplicate_plan(self):
        plan = fixture()
        plan["action"] = "source_selection_duplicate"
        plan["ci_run_id"] = None
        return plan

    def test_duplicate_warning_delivered_and_deduplicated(self):
        self.competing_owner_pr()

        warning = Mock(return_value=self.duplicate_plan())

        first = self.sweep(duplicate_collector=warning)
        second = self.sweep(duplicate_collector=warning)

        self.assertTrue(first["successful"])
        self.assertTrue(second["successful"])

        self.assertEqual(
            first["results"][0]["outcome"], "delivered"
        )
        self.assertEqual(
            second["results"][0]["outcome"], "already_delivered"
        )

        self.collector.assert_not_called()
        self.send.assert_called_once()

    def test_duplicate_resolved_during_collection(self):
        self.competing_owner_pr()

        def resolved(number, revision):
            self.rows.pop()
            return self.duplicate_plan()

        self.sweep(duplicate_collector=resolved)

        self.collector.assert_not_called()
        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_collision_appearing_during_merge_collection(self):
        def collect(number, revision):
            self.competing_owner_pr()
            return fixture()

        self.collector.side_effect = collect

        result = self.sweep()

        self.assertEqual(
            result["results"][0]["outcome"], "not_eligible"
        )

        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_duplicate_path_cannot_send_merge_review(self):
        self.competing_owner_pr()

        warning = Mock(return_value=fixture())

        result = self.sweep(duplicate_collector=warning)

        self.assertFalse(result["successful"])
        self.assertEqual(
            result["results"][0]["outcome"], "collection_error"
        )

        self.collector.assert_not_called()
        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_foreign_pr_ignored(self):
        foreign = pull()

        foreign["id"] = 101
        foreign["number"] = 75
        foreign["head"]["repo"]["id"] = 999

        self.rows.append(foreign)

        self.assertEqual(
            len(open_candidates(self.read)), 1
        )

    def test_ineligible_pr_never_delivers(self):
        self.collector.return_value = None

        result = self.sweep()

        self.assertTrue(result["successful"])
        self.assertEqual(
            result["results"][0]["outcome"],
            "not_eligible",
        )

        self.send.assert_not_called()

    def test_changed_identity_rejected(self):
        plan = fixture()
        plan["pr_id"] = 999

        self.collector.return_value = plan

        result = self.sweep()

        self.assertFalse(result["successful"])
        self.assertEqual(
            result["results"][0]["outcome"],
            "collection_error",
        )

        self.send.assert_not_called()

    def test_closed_during_delivery_recheck(self):
        calls = 0

        def collect(number, revision):
            nonlocal calls
            calls += 1

            if calls == 2:
                self.rows.clear()
                return None

            return fixture()

        self.collector.side_effect = collect

        result = self.sweep()

        self.assertEqual(
            result["results"][0]["outcome"], "ineligible"
        )

        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_ambiguous_delivery_is_observable(self):
        self.send.side_effect = TimeoutError("synthetic")

        first = self.sweep()
        second = self.sweep()

        self.assertFalse(first["successful"])
        self.assertFalse(second["successful"])

        self.assertEqual(
            first["results"][0]["outcome"],
            "delivery_unconfirmed",
        )

        self.assertEqual(
            second["results"][0]["outcome"],
            "delivery_held",
        )

        self.send.assert_called_once()

    def test_collection_failure_is_sanitized(self):
        self.collector.side_effect = ValueError(
            "synthetic-secret-value"
        )

        result = self.sweep()

        self.assertFalse(result["successful"])
        self.assertNotIn(
            "synthetic-secret-value", str(result)
        )


class WorkflowContractTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT / WORKFLOW).read_text()

    def test_trusted_checkout_and_environment(self):
        for expected in (
            "environment: packages-notifications",
            "ref: ${{ github.sha }}",
            "persist-credentials: false",
            "github.ref == 'refs/heads/main'",
            "github.run_attempt == 1",
            'test "$GITHUB_WORKFLOW_SHA" = "$GITHUB_SHA"',
            "group: source-selection-owner-notifications",
            "cancel-in-progress: false",
        ):
            self.assertIn(expected, self.source)

        self.assertNotIn("head_sha }}", self.source)
        self.assertNotIn("pull_request_target:", self.source)
        self.assertNotIn("actions/download-artifact@", self.source)

    def test_least_privilege(self):
        self.assertEqual(
            self.source.count("issues: write"), 1
        )

        for forbidden in (
            "contents: write",
            "actions: write",
            "pull-requests: write",
            "ARCH_REPO_SIGNING",
            "arch-repo-publish",
        ):
            self.assertNotIn(forbidden, self.source)

    def test_credentials_are_step_local(self):
        before, delivery = self.source.split(
            "      - name: Reconcile actionable "
            "source-selection notifications\n",
            1,
        )

        for name in (
            "PUSHOVER_APP_TOKEN",
            "PUSHOVER_USER_KEY",
        ):
            self.assertNotIn(name, before)
            self.assertEqual(
                delivery.count(name + ":"), 1
            )

        self.assertIn("inputs.deliver", delivery)
        self.assertIn("default: false", before)

    def test_native_ci_registration(self):
        ci = (
            ROOT / ".github/workflows/test-package-pipeline.yml"
        ).read_text()

        self.assertIn(
            f'      - "{WORKFLOW}"', ci
        )

        for suite in (
            "test_selection_ci_qualification.py",
            "test_selection_pr_eligibility.py",
            "test_selection_owner_delivery.py",
            "test_selection_notification_io.py",
            "test_selection_notification_collect.py",
            "test_selection_notification_controller.py",
        ):
            self.assertEqual(ci.count(f"'{suite}'"), 1)


if __name__ == "__main__":
    unittest.main()
