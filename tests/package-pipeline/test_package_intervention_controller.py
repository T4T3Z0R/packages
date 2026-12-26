import copy
import json
import sys
import unittest

from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from package_intervention_controller import (
    activation, admitted_context, history_allowed,
    discover, refresh, reconcile, CONFIG, CRON, WORKFLOW,
)

from package_intervention_delivery import Ledger
from selection_ci_qualification import REPOSITORY, REPOSITORY_ID

from test_package_intervention_delivery import (
    plan, issue,
)

from test_package_intervention_admission import run

BASE = "a" * 40

DISABLED = {
    "schema_version": 1,
    "enabled": False,
    "activation_after": None,
    "ledger": None,
    "historical_attempts": [],
}

ENABLED = {
    "schema_version": 1,
    "enabled": True,
    "activation_after": "2026-12-26T12:00:00Z",
    "ledger": {"number": 90, "issue_id": 500},
    "historical_attempts": [],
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


def dated_run():
    return run() | {
        "created_at": "2026-12-25T12:00:00Z",
        "run_started_at": "2026-12-25T12:01:00Z",
    }


class ActivationTests(unittest.TestCase):
    def test_disabled_default(self):
        state = activation(DISABLED)

        self.assertFalse(state.enabled)
        self.assertIsNone(state.ledger)

    def test_repository_configuration_is_valid(self):
        activation(
            json.loads((ROOT / CONFIG).read_text())
        )

    def test_enabled_requires_ledger_and_cutoff(self):
        state = activation(ENABLED)

        self.assertTrue(state.enabled)
        self.assertEqual(state.ledger, Ledger(90, 500))

        for changes in (
            {"ledger": None},
            {"activation_after": None},
            {"enabled": "true"},
            {"schema_version": True},
        ):
            with self.assertRaises(ValueError):
                activation(ENABLED | changes)

    def test_disabled_cannot_retain_delivery_authority(self):
        with self.assertRaises(ValueError):
            activation(ENABLED | {"enabled": False})

    def test_historical_failure_excluded(self):
        self.assertFalse(
            history_allowed(
                dated_run(), activation(ENABLED)
            )
        )

    def test_new_failure_included(self):
        record = dated_run()

        record["created_at"] = "2026-12-26T12:01:00Z"
        record["run_started_at"] = "2026-12-26T12:02:00Z"

        self.assertTrue(
            history_allowed(record, activation(ENABLED))
        )

    def test_new_attempt_after_activation(self):
        record = dated_run()

        record["run_attempt"] = 2
        record["run_started_at"] = "2026-12-26T12:01:00Z"

        self.assertTrue(
            history_allowed(record, activation(ENABLED))
        )

    def test_explicit_historical_attempt(self):
        state = activation(ENABLED | {
            "historical_attempts": [{
                "run_id": 100,
                "run_attempt": 1,
            }]
        })

        record = dated_run()

        self.assertTrue(history_allowed(record, state))

        record["run_attempt"] = 2

        self.assertFalse(history_allowed(record, state))

    def test_manual_dry_run_and_schedule(self):
        event = {
            "inputs": {
                "expected_revision": BASE,
                "deliver": "false",
            }
        }

        self.assertEqual(
            admitted_context(context(), event),
            (BASE, 1000, False),
        )

        env = context() | {
            "GITHUB_EVENT_NAME": "schedule"
        }

        self.assertEqual(
            admitted_context(env, {"schedule": CRON}),
            (BASE, 1000, True),
        )

    def test_untrusted_context_rejected(self):
        event = {
            "inputs": {
                "expected_revision": BASE,
                "deliver": "true",
            }
        }

        for key, value in (
            ("GITHUB_ACTOR", "external"),
            ("GITHUB_REF", "refs/heads/custom"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("GITHUB_WORKFLOW_SHA", "c" * 40),
            ("GITHUB_WORKFLOW_REF", "external"),
        ):
            with self.assertRaises(ValueError):
                admitted_context(
                    context() | {key: value}, event
                )


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.policy = activation(ENABLED)
        self.plan = plan()

        self.comments = []
        self.post = Mock(side_effect=self.persist)
        self.send = Mock(return_value="receipt-1")

        self.discoverer = Mock(
            return_value=([], [self.plan])
        )

        self.refresher = Mock(
            side_effect=lambda *a, **k: self.plan.copy()
        )

    def read(self, target):
        if target.endswith("/git/ref/heads/main"):
            return {
                "ref": "refs/heads/main",
                "object": {
                    "type": "commit",
                    "sha": BASE,
                },
            }

        if target.endswith("/issues/90"):
            return issue(len(self.comments))

        raise AssertionError(target)

    def persist(self, number, body):
        self.assertEqual(number, 90)

        result = {
            "id": len(self.comments) + 1,
            "body": body,
            "user": {"login": "github-actions[bot]"},
        }

        self.comments.append(result)

        return copy.deepcopy(result)

    def reconcile(self, requested=False, policy=None):
        return reconcile(
            ROOT, BASE, 1000,
            self.policy if policy is None else policy,
            requested,
            read=self.read,
            comments=lambda n: copy.deepcopy(self.comments),
            post=self.post,
            send=self.send,
            discoverer=self.discoverer,
            refresher=self.refresher,
        )

    def test_disabled_rejects_delivery_before_discovery(self):
        with self.assertRaises(ValueError):
            self.reconcile(True, activation(DISABLED))

        self.discoverer.assert_not_called()
        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_disabled_inventory_is_read_only(self):
        result = self.reconcile(
            False, activation(DISABLED)
        )

        self.assertEqual(
            result["results"][0]["outcome"],
            "eligible_unconfigured",
        )

        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_enabled_dry_run_never_writes(self):
        result = self.reconcile()

        self.assertEqual(
            result["results"][0]["outcome"],
            "eligible_dry_run",
        )

        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_delivery_reconciles_without_duplicate(self):
        first = self.reconcile(True)
        second = self.reconcile(True)

        self.assertEqual(
            first["results"][0]["outcome"],
            "delivered",
        )

        self.assertEqual(
            second["results"][0]["outcome"],
            "already_delivered",
        )

        self.assertEqual(self.post.call_count, 2)
        self.send.assert_called_once()

    def test_ambiguous_delivery_remains_observable(self):
        self.send.side_effect = TimeoutError()

        first = self.reconcile(True)
        second = self.reconcile(True)

        self.assertFalse(first["successful"])
        self.assertFalse(second["successful"])

        self.assertEqual(
            second["results"][0]["outcome"],
            "delivery_held",
        )

        self.send.assert_called_once()

    def test_discovery_error_prevents_all_delivery(self):
        self.discoverer.side_effect = ValueError()

        with self.assertRaises(ValueError):
            self.reconcile(True)

        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_recheck_resolved_intervention(self):
        self.refresher.side_effect = None
        self.refresher.return_value = None

        result = self.reconcile(True)

        self.assertEqual(
            result["results"][0]["outcome"],
            "ineligible",
        )

        self.post.assert_not_called()
        self.send.assert_not_called()

    def test_changed_state_after_claim(self):
        self.refresher.side_effect = (
            lambda *a, **k:
                None if self.comments else self.plan.copy()
        )

        result = self.reconcile(True)

        self.assertEqual(
            result["results"][0]["outcome"],
            "eligibility_changed_after_claim",
        )

        self.send.assert_not_called()

    def test_ledger_must_exist_even_for_empty_inventory(self):
        self.discoverer.return_value = ([], [])

        self.read = lambda target: (
            issue() | {"id": 999}
            if target.endswith("/issues/90")
            else {
                "ref": "refs/heads/main",
                "object": {
                    "type": "commit",
                    "sha": BASE,
                },
            }
        )

        with self.assertRaises(ValueError):
            self.reconcile(True)

        self.send.assert_not_called()

    def test_hold_is_not_success(self):
        self.discoverer.return_value = (
            [{"disposition": "approval_delivery_unconfirmed"}],
            [],
        )

        result = self.reconcile()

        self.assertFalse(result["successful"])
        self.assertEqual(len(result["holds"]), 1)


class DiscoveryTests(unittest.TestCase):
    def test_old_pending_approval_remains_visible(self):
        pending = dated_run()

        pending.update(
            status="waiting",
            conclusion=None,
            path=".github/workflows/maintain-package-pool.yml",
        )

        expected = plan("approve_maintain")

        collector = Mock(return_value=expected)
        inspector = Mock()

        def read(target):
            if target.endswith("/git/ref/heads/main"):
                return {
                    "ref": "refs/heads/main",
                    "object": {
                        "type": "commit",
                        "sha": BASE,
                    },
                }

            if target.endswith("/environments/arch-repo-publish"):
                return {
                    "name": "arch-repo-publish",
                    "can_admins_bypass": False,
                    "deployment_branch_policy": {
                        "protected_branches": False,
                        "custom_branch_policies": True,
                    },
                    "protection_rules": [
                        {
                            "type": "required_reviewers",
                            "prevent_self_review": False,
                            "reviewers": [{
                                "type": "User",
                                "reviewer": {
                                    "login": "T4T3Z0R",
                                },
                            }],
                        },
                        {"type": "branch_policy"},
                    ],
                }

            if "/deployment-branch-policies?" in target:
                return {
                    "total_count": 1,
                    "branch_policies": [{
                        "name": "main",
                        "type": "branch",
                    }],
                }

            raise AssertionError(target)

        observations, plans = discover(
            ROOT, BASE, activation(ENABLED),
            read=read,
            list_runs=lambda read: [pending],
            inspector=inspector,
            collector=collector,
            controller_collector=lambda *a, **k: None,
        )

        self.assertEqual(plans, [expected])
        self.assertEqual(observations, [expected])

        inspector.assert_not_called()
        collector.assert_called_once()


class WorkflowTests(unittest.TestCase):
    def test_trusted_workflow_contract(self):
        source = (ROOT / WORKFLOW).read_text()

        for text in (
            "environment: packages-notifications",
            "ref: ${{ github.sha }}",
            "fetch-depth: 0",
            "persist-credentials: false",
            "cancel-in-progress: false",
            "group: package-intervention-owner-notifications",
            "default: false",
            "steps.activation.outputs.enabled == 'true'",
            'cron: "10,40 * * * *"',
        ):
            self.assertIn(text, source)

        for forbidden in (
            "contents: write",
            "actions: write",
            "deployments: write",
            "arch-repo-publish",
            "pull_request_target:",
            "actions/download-artifact@",
        ):
            self.assertNotIn(forbidden, source)

        self.assertEqual(source.count("issues: write"), 1)

    def test_native_ci_registration(self):
        source = (
            ROOT / ".github/workflows/test-package-pipeline.yml"
        ).read_text()

        self.assertIn(f'      - "{WORKFLOW}"', source)
        self.assertIn(f'      - "{CONFIG}"', source)

        self.assertEqual(
            source.count(
                "'test_package_intervention_controller.py'"
            ),
            1,
        )


if __name__ == "__main__":
    unittest.main()
