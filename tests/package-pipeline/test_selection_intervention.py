import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from selection_intervention import (
    collect_problem, problem_kind, latest_guarded_run,
)
from selection_owner_delivery import (
    deliver, identity, message, read_state,
)
from test_selection_owner_delivery import Harness, fixture
from test_selection_notification_collect import SyntheticRepository

STAMP = "2026-12-26T12:00:00Z"


class InterventionTests(unittest.TestCase):
    def test_stale_parent(self):
        self.assertEqual(
            problem_kind("a", "b", True, None),
            "source_selection_stale_base",
        )

    def test_conflict(self):
        self.assertEqual(
            problem_kind("a", "a", False, None),
            "source_selection_conflict",
        )

    def test_completed_failure(self):
        for conclusion in (
            "failure", "timed_out", "startup_failure", "action_required"
        ):
            self.assertEqual(
                problem_kind(
                    "a", "a", True,
                    {"status": "completed", "conclusion": conclusion},
                ),
                "source_selection_ci_failed",
            )

    def test_running_and_successful_ci_silent(self):
        for status, conclusion in (
            ("in_progress", None),
            ("completed", "success"),
            ("completed", "cancelled"),
        ):
            self.assertIsNone(problem_kind(
                "a", "a", True,
                {"status": status, "conclusion": conclusion},
            ))

    def test_exact_head_failed_ci(self):
        repo = SyntheticRepository()
        repo.run["conclusion"] = "failure"

        result = collect_problem(
            74, repo.base, read=repo.read, as_of=STAMP, discovery=repo.discovery
        )

        self.assertIsNotNone(result)
        self.assertEqual(
            result["action"], "source_selection_ci_failed"
        )
        self.assertEqual(result["ci_run_id"], repo.run["id"])

    def test_closed_pr_cannot_alert(self):
        repo = SyntheticRepository()
        repo.pr["state"] = "closed"
        repo.run["conclusion"] = "failure"

        self.assertIsNone(collect_problem(
            74, repo.base, read=repo.read, as_of=STAMP, discovery=repo.discovery
        ))

    def test_revoked_approval_cannot_alert(self):
        repo = SyntheticRepository()
        repo.pr["mergeable"] = False
        repo.issue["labels"] = []

        self.assertIsNone(collect_problem(
            74, repo.base, read=repo.read, as_of=STAMP, discovery=repo.discovery
        ))

    def test_conflicting_pr_description_rejected(self):
        repo = SyntheticRepository()
        repo.pr["mergeable"] = False
        repo.pr["body"] += "\n- Package: `another-package`"

        self.assertIsNone(collect_problem(
            74, repo.base, read=repo.read, as_of=STAMP, discovery=repo.discovery
        ))

    def test_newer_success_supersedes_failed_run(self):
        repo = SyntheticRepository()

        older = copy.deepcopy(repo.run)
        older["id"] = repo.run["id"] - 1
        older["conclusion"] = "failure"

        repo.runs = [older, repo.run]

        self.assertIsNone(collect_problem(
            74, repo.base, read=repo.read, as_of=STAMP, discovery=repo.discovery
        ))


    def test_duplicate_warning_requires_approved_selection(self):
        repo = SyntheticRepository()

        result = collect_problem(
            74, repo.base, read=repo.read,
            as_of=STAMP, duplicate=True,
            discovery=repo.discovery,
        )

        self.assertEqual(
            result["action"], "source_selection_duplicate"
        )
        self.assertIsNone(result["ci_run_id"])

        repo.discovery.assert_not_called()

    def test_duplicate_with_revoked_approval_is_not_admitted(self):
        repo = SyntheticRepository()
        repo.issue["labels"] = []

        self.assertIsNone(collect_problem(
            74, repo.base, read=repo.read,
            as_of=STAMP, duplicate=True,
            discovery=repo.discovery,
        ))

    def test_upstream_candidate_changed(self):
        repo = SyntheticRepository()

        repo.upstream[0]["candidate"] = "v10.0.0"

        result = collect_problem(
            74, repo.base, read=repo.read,
            as_of=STAMP, discovery=repo.discovery,
        )

        self.assertEqual(
            result["action"],
            "source_selection_candidate_changed",
        )

        self.assertEqual(result["candidate"], repo.candidate)
        self.assertIsNone(result["ci_run_id"])

    def test_upstream_withdrawn_candidate(self):
        repo = SyntheticRepository()

        repo.upstream[0].update(
            candidate=repo.selected,
            status="unchanged",
            reason="same-source",
        )

        result = collect_problem(
            74, repo.base, read=repo.read,
            as_of=STAMP, discovery=repo.discovery,
        )

        self.assertEqual(
            result["action"],
            "source_selection_candidate_changed",
        )

    def test_current_verified_candidate_is_silent(self):
        repo = SyntheticRepository()

        self.assertIsNone(collect_problem(
            74, repo.base, read=repo.read,
            as_of=STAMP, discovery=repo.discovery,
        ))

    def test_discovery_error_is_not_supersession(self):
        repo = SyntheticRepository()

        repo.upstream[0].update(
            status="blocked",
            reason="discovery-error",
        )

        with self.assertRaises(ValueError):
            collect_problem(
                74, repo.base, read=repo.read,
                as_of=STAMP, discovery=repo.discovery,
            )



class DeliveryTests(unittest.TestCase):
    def warning(self, action="source_selection_ci_failed"):
        result = fixture()
        result["action"] = action

        if action != "source_selection_ci_failed":
            result["ci_run_id"] = None

        return result

    def test_warning_is_not_merge_authorization(self):
        for action in (
            "source_selection_stale_base",
            "source_selection_conflict",
            "source_selection_ci_failed",
            "source_selection_duplicate",
            "source_selection_candidate_changed",
        ):
            plan = self.warning(action)
            payload = message(plan)

            self.assertIn("Do not merge", payload["message"])
            self.assertNotIn("mark ready", payload["message"])
            self.assertEqual(
                payload["url"],
                "https://github.com/T4T3Z0R/packages/pull/74",
            )

    def test_failed_ci_and_merge_ready_have_distinct_receipts(self):
        h = Harness()

        h.plan = self.warning()

        self.assertEqual(h.run(1000), "delivered")
        self.assertEqual(h.run(1001), "already_delivered")

        h.plan = fixture()

        self.assertEqual(h.run(1002), "delivered")
        self.assertEqual(h.run(1003), "already_delivered")

        self.assertEqual(len(h.sent), 2)
        self.assertEqual(len(h.comments), 4)

    def test_old_merge_receipt_compatible_with_intervention(self):
        h = Harness()

        self.assertEqual(h.run(1000), "delivered")

        h.plan = self.warning("source_selection_stale_base")

        self.assertEqual(h.run(1001), "delivered")
        self.assertEqual(h.run(1002), "already_delivered")

        h.plan = fixture()

        self.assertEqual(h.run(1003), "already_delivered")

    def test_resolved_warning_stops_before_claim(self):
        h = Harness()
        h.plan = self.warning()
        h.recheck = lambda: fixture()

        self.assertEqual(h.run(), "ineligible")
        self.assertEqual(h.comments, [])
        self.assertEqual(h.sent, [])

    def test_new_warning_actions_have_independent_receipts(self):
        h = Harness()

        h.plan = self.warning("source_selection_duplicate")

        self.assertEqual(h.run(1000), "delivered")
        self.assertEqual(h.run(1001), "already_delivered")

        h.plan = self.warning("source_selection_candidate_changed")

        self.assertEqual(h.run(1002), "delivered")
        self.assertEqual(h.run(1003), "already_delivered")

        h.plan = fixture()

        self.assertEqual(h.run(1004), "delivered")
        self.assertEqual(h.run(1005), "already_delivered")

        self.assertEqual(len(h.sent), 3)
        self.assertEqual(len(h.comments), 6)

    def test_invalid_ci_identity(self):
        plan = self.warning()
        plan["ci_run_id"] = None

        with self.assertRaises(ValueError):
            identity(plan)

        plan = self.warning("source_selection_conflict")
        plan["ci_run_id"] = 500

        with self.assertRaises(ValueError):
            identity(plan)


if __name__ == "__main__":
    unittest.main()
