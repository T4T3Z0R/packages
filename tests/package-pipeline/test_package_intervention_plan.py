import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from package_intervention_plan import project
from selection_ci_qualification import REPOSITORY, REPOSITORY_ID

PACKAGE = "ghostty"
TARGET = "a" * 64


def ledger(decision="needs_validation", **changes):
    data = {
        "package": PACKAGE,
        "decision": decision,
        "active_runs": [],
        "manual_review_runs": [],
        "published_runs": [],
        "validated_runs": [],
        "history_count": 10,
    }

    data.update(changes)
    return data


def run(conclusion="failure"):
    repo = {
        "id": REPOSITORY_ID,
        "full_name": REPOSITORY,
    }

    return {
        "id": 100,
        "run_attempt": 1,
        "path": ".github/workflows/publish-ghostty.yml",
        "event": "workflow_dispatch",
        "head_branch": "main",
        "repository": dict(repo),
        "head_repository": dict(repo),
        "head_sha": "b" * 40,
        "actor": {"login": "T4T3Z0R"},
        "triggering_actor": {"login": "T4T3Z0R"},
        "status": "completed",
        "conclusion": conclusion,
    }


class InterventionTests(unittest.TestCase):
    def plan(self, state, latest=None):
        result = project(
            PACKAGE, TARGET, state, latest=latest
        )

        self.assertFalse(result["notification_authorized"])

        return result

    def test_routine_validation_requirement_is_silent(self):
        result = self.plan(ledger())

        self.assertEqual(result["potential_actions"], [])
        self.assertEqual(
            result["observation"],
            "no_qualified_current_build",
        )

    def test_active_operation_suppresses_earlier_failure(self):
        result = self.plan(
            ledger("in_flight", active_runs=[101]),
            run(),
        )

        self.assertEqual(result["potential_actions"], [])

    def test_published_package_does_not_alert(self):
        result = self.plan(
            ledger("published", published_runs=[101]),
            run(),
        )

        self.assertEqual(result["potential_actions"], [])

    def test_manual_recovery_not_hidden_by_publication(self):
        result = self.plan(ledger(
            "manual_review",
            manual_review_runs=[100],
            published_runs=[101],
        ))

        item, = result["potential_actions"]

        self.assertEqual(
            item["action"], "review_release_history"
        )
        self.assertEqual(
            item["disposition"],
            "check_existing_notification",
        )

    def test_multiple_unresolved_runs_preserved(self):
        result = self.plan(ledger(
            "manual_review", manual_review_runs=[102, 100]
        ))

        self.assertEqual(
            [a["run_id"] for a in result["potential_actions"]],
            [100, 102],
        )

    def test_unsigned_success_requires_release_intent(self):
        result = self.plan(
            ledger("validated", validated_runs=[100])
        )

        item, = result["potential_actions"]

        self.assertEqual(
            item["disposition"],
            "verify_outstanding_release_intent",
        )

    def test_real_failure_has_exact_run_link(self):
        for conclusion in (
            "failure", "timed_out",
            "startup_failure", "action_required",
        ):
            with self.subTest(conclusion=conclusion):
                result = self.plan(
                    ledger(), run(conclusion)
                )

                item, = result["potential_actions"]

                self.assertEqual(
                    item["action"],
                    "investigate_unsigned_validation",
                )

                self.assertEqual(
                    item["url"],
                    f"https://github.com/{REPOSITORY}/actions/runs/100",
                )

                self.assertEqual(item["run_attempt"], 1)
                self.assertEqual(item["fingerprint"], TARGET)

    def test_cancelled_is_not_automatic_retry_request(self):
        result = self.plan(
            ledger(), run("cancelled")
        )

        self.assertEqual(result["potential_actions"], [])

    def test_success_without_valid_artifact_is_not_failure(self):
        result = self.plan(
            ledger(), run("success")
        )

        self.assertEqual(result["potential_actions"], [])

    def test_wrong_production_identity_rejected(self):
        mutations = {
            "head_branch": "development",
            "path": ".github/workflows/other.yml",
            "event": "pull_request",
            "id": True,
            "run_attempt": 0,
            "head_sha": "invalid",
            "status": "in_progress",
            "repository": {"id": 999},
            "head_repository": {"id": 999},
            "actor": {"login": "external-user"},
            "triggering_actor": {"login": "external-user"},
        }

        for field, value in mutations.items():
            with self.subTest(field=field):
                record = run()
                record[field] = value

                with self.assertRaises(ValueError):
                    self.plan(ledger(), record)

    def test_inconsistent_ledger_rejected(self):
        for state in (
            ledger("published"),
            ledger(active_runs=[100]),
            ledger("validated", validated_runs=[100, 100]),
            ledger("manual_review", manual_review_runs=[True]),
            ledger("validated", validated_runs=[100], history_count=0),
        ):
            with self.assertRaises(ValueError):
                self.plan(state)

    def test_invalid_fingerprint_rejected(self):
        with self.assertRaises(ValueError):
            project(PACKAGE, "invalid", ledger())


if __name__ == "__main__":
    unittest.main()
