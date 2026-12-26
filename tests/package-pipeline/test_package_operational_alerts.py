import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from package_operational_alerts import (
    controller_failure, CONTROLLER,
)
from package_intervention_delivery import (
    identity,
)
from package_intervention_admission import admit
from selection_ci_qualification import REPOSITORY, REPOSITORY_ID
from test_package_intervention_admission import (
    run, jobs, failure_plan, REVISION,
)


class ControllerFailureTests(unittest.TestCase):
    def setUp(self):
        self.record = run() | {
            "path": CONTROLLER,
            "event": "push",
        }

        self.records = [self.record]

    def read(self, target):
        if target.endswith("/git/ref/heads/main"):
            return {
                "ref": "refs/heads/main",
                "object": {
                    "type": "commit",
                    "sha": REVISION,
                },
            }

        if "/actions/workflows/" in target:
            return {
                "total_count": len(self.records),
                "workflow_runs": copy.deepcopy(self.records),
            }

        if "/jobs?" in target:
            return {"total_count": 0, "jobs": []}

        for row in self.records:
            if (
                target.endswith(f"/runs/{row['id']}")
                or target.endswith(
                    f"/runs/{row['id']}/attempts/{row['run_attempt']}"
                )
            ):
                return copy.deepcopy(row)

        raise AssertionError(target)

    def test_current_controller_failure(self):
        plan = controller_failure(
            self.read, REVISION, allowed=lambda run: True
        )

        self.assertEqual(
            identity(plan)["action"],
            "investigate_controller_failure",
        )

        self.assertEqual(plan["run_id"], self.record["id"])

    def test_newer_success_supersedes_failure(self):
        self.records.append(
            self.record | {"id": 101, "conclusion": "success"}
        )

        self.assertIsNone(controller_failure(
            self.read, REVISION, allowed=lambda run: True
        ))

    def test_activation_boundary_respected(self):
        self.assertIsNone(controller_failure(
            self.read, REVISION, allowed=lambda run: False
        ))

    def test_untrusted_controller_run_rejected(self):
        self.record["actor"] = {"login": "external"}

        with self.assertRaises(ValueError):
            controller_failure(
                self.read, REVISION, allowed=lambda run: True
            )


class ReleaseHistoryTests(unittest.TestCase):
    def test_missing_coverage_manual_review(self):
        potential = failure_plan() | {
            "action": "review_release_history",
        }

        plan = admit(
            run(conclusion="success"),
            jobs("success", "skipped", "skipped"),
            [],
            current_main=REVISION,
            failure_plan=potential,
        )

        self.assertEqual(
            identity(plan)["action"], "review_release_history"
        )

    def test_existing_publisher_coverage_not_duplicated(self):
        potential = failure_plan() | {
            "action": "review_release_history",
        }

        plan = admit(
            run(),
            jobs("success", "success", "failure"),
            [],
            current_main=REVISION,
            failure_plan=potential,
        )

        self.assertIsNone(plan["action"])

    def test_cancelled_approval_not_repeated(self):
        plan = admit(
            run(conclusion="cancelled"),
            jobs("success", "skipped", "skipped"),
            [],
            current_main=REVISION,
            failure_plan=failure_plan() | {
                "action": "review_release_history",
            },
        )

        self.assertIsNone(plan["action"])


if __name__ == "__main__":
    unittest.main()
