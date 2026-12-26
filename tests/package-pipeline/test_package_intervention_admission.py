import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from package_intervention_admission import (
    admit, collect, APPROVAL_JOB, APPROVAL_STEP,
)

from package_release_contract import CONTRACTS
from selection_ci_qualification import (
    REPOSITORY, REPOSITORY_ID,
)

REVISION = "a" * 40
TARGET = "b" * 64


def run(status="completed", conclusion="failure"):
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
        "head_sha": REVISION,
        "repository": dict(repo),
        "head_repository": dict(repo),
        "actor": {"login": "T4T3Z0R"},
        "triggering_actor": {"login": "T4T3Z0R"},
        "status": status,
        "conclusion": conclusion,
    }


def job(name, number, conclusion, steps=None):
    return {
        "id": number,
        "run_id": 100,
        "run_attempt": 1,
        "head_sha": REVISION,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "steps": steps or [],
    }


def jobs(
    validation="failure",
    approval="skipped",
    publication="skipped",
):
    return [
        job(
            CONTRACTS["ghostty"].validation_job,
            200, validation,
        ),
        job(APPROVAL_JOB, 201, approval),
        job("Sign and publish Ghostty", 202, publication),
    ]


def pending():
    return [{
        "environment": {
            "id": 300,
            "name": "arch-repo-publish",
        },
        "reviewers": [{
            "type": "User",
            "reviewer": {"login": "T4T3Z0R"},
        }],
        "current_user_can_approve": False,
    }]


def failure_plan():
    return {
        "repository": REPOSITORY,
        "package": "ghostty",
        "action": "investigate_unsigned_validation",
        "run_id": 100,
        "run_attempt": 1,
        "revision": REVISION,
        "fingerprint": TARGET,
    }


class AdmissionTests(unittest.TestCase):
    def decide(self, record, records, deployments=None, **kwargs):
        result = admit(
            record, records, deployments or [],
            current_main=REVISION,
            **kwargs,
        )

        self.assertFalse(result["notification_authorized"])

        return result

    def test_exact_current_unsigned_failure(self):
        result = self.decide(
            run(), jobs(),
            failure_plan=failure_plan(),
        )

        self.assertEqual(
            result["action"],
            "investigate_unsigned_validation",
        )
        self.assertEqual(result["fingerprint"], TARGET)

    def test_failure_without_ledger_authority(self):
        result = self.decide(run(), jobs())

        self.assertIsNone(result["action"])

    def test_wrong_failure_identity(self):
        for field, value in (
            ("run_id", 999),
            ("run_attempt", 2),
            ("revision", "c" * 40),
            ("fingerprint", "invalid"),
            ("package", "yazi"),
        ):
            with self.subTest(field=field):
                plan = failure_plan()
                plan[field] = value

                result = self.decide(
                    run(), jobs(), failure_plan=plan,
                )

                self.assertIsNone(result["action"])

    def test_publication_success_with_notification_failure(self):
        result = self.decide(
            run(),
            jobs("success", "failure", "success"),
        )

        self.assertEqual(
            result["disposition"], "publication_complete"
        )

        self.assertIsNone(result["action"])

    def test_postvalidation_failure_not_mislabeled(self):
        result = self.decide(
            run(),
            jobs("success", "success", "failure"),
            failure_plan=failure_plan(),
        )

        self.assertIsNone(result["action"])

    def test_cancelled_is_silent(self):
        result = self.decide(
            run(conclusion="cancelled"), jobs(),
            failure_plan=failure_plan(),
        )

        self.assertIsNone(result["action"])

    def test_existing_approval_notice_suppressed(self):
        records = jobs("success", "success")

        records[1]["steps"] = [{
            "name": APPROVAL_STEP,
            "status": "completed",
            "conclusion": "success",
        }]

        result = self.decide(
            run("waiting", None),
            records, pending(),
            signing_policy_verified=True,
        )

        self.assertEqual(
            result["disposition"],
            "existing_approval_notification",
        )

        self.assertIsNone(result["action"])

    def test_unattempted_approval_notification(self):
        result = self.decide(
            run("waiting", None),
            jobs("success", "skipped"),
            pending(),
            signing_policy_verified=True,
        )

        self.assertEqual(
            result["action"], "approve_publication"
        )

    def test_ambiguous_notification_is_not_resent(self):
        for conclusion in (
            "failure", "cancelled", "timed_out",
        ):
            with self.subTest(conclusion=conclusion):
                records = jobs("success", conclusion)

                records[1]["steps"] = [{
                    "name": APPROVAL_STEP,
                    "status": "completed",
                    "conclusion": conclusion,
                }]

                result = self.decide(
                    run("waiting", None),
                    records, pending(),
                    signing_policy_verified=True,
                )

                self.assertEqual(
                    result["disposition"],
                    "approval_delivery_unconfirmed",
                )

                self.assertIsNone(result["action"])

    def test_pending_notification_job_is_not_duplicated(self):
        records = jobs("success")

        records[1]["status"] = "in_progress"
        records[1]["conclusion"] = None

        result = self.decide(
            run("waiting", None),
            records, pending(),
            signing_policy_verified=True,
        )

        self.assertIsNone(result["action"])

    def test_maintenance_and_recovery_pending(self):
        for workflow, expected in (
            ("maintain-package-pool.yml", "approve_maintain"),
            ("recover-package-publication.yml", "approve_restore"),
        ):
            record = run("waiting", None)

            record["path"] = (
                ".github/workflows/" + workflow
            )

            result = self.decide(
                record, [], pending(),
                signing_policy_verified=True,
            )

            self.assertEqual(result["action"], expected)

    def test_pending_requires_verified_policy(self):
        with self.assertRaises(ValueError):
            self.decide(
                run("waiting", None),
                jobs("success"),
                pending(),
            )

    def test_wrong_pending_reviewer(self):
        deployments = pending()

        deployments[0]["reviewers"][0]["reviewer"] = {
            "login": "external"
        }

        with self.assertRaises(ValueError):
            self.decide(
                run("waiting", None),
                jobs("success"),
                deployments,
                signing_policy_verified=True,
            )

    def test_stale_pending_operation(self):
        result = admit(
            run("waiting", None),
            jobs("success"),
            pending(),
            current_main="c" * 40,
            signing_policy_verified=True,
        )

        self.assertEqual(
            result["disposition"],
            "stale_pending_operation",
        )

        self.assertIsNone(result["action"])

    def test_foreign_job_rejected(self):
        for field, value in (
            ("run_id", 999),
            ("run_attempt", 2),
            ("head_sha", "c" * 40),
        ):
            records = jobs()
            records[0][field] = value

            with self.assertRaises(ValueError):
                self.decide(run(), records)

    def test_duplicate_job_rejected(self):
        records = jobs()

        records.append(copy.deepcopy(records[0]))

        with self.assertRaises(ValueError):
            self.decide(run(), records)

    def test_completed_run_cannot_have_pending_approval(self):
        with self.assertRaises(ValueError):
            self.decide(
                run(), jobs(), pending(),
                signing_policy_verified=True,
            )

    def test_readonly_collection_rechecks_state(self):
        record = run()
        records = jobs()

        endpoint = (
            f"repos/{REPOSITORY}/actions/runs/100"
        )

        responses = {
            endpoint: record,
            endpoint + "/attempts/1": record,
            endpoint + "/attempts/1/jobs?per_page=100&page=1": {
                "total_count": len(records),
                "jobs": records,
            },
            endpoint + "/pending_deployments": [],
        }

        read = Mock(
            side_effect=lambda key: copy.deepcopy(responses[key])
        )

        result = collect(
            read, 100, REVISION,
            failure_plan=failure_plan(),
        )

        self.assertEqual(
            result["action"],
            "investigate_unsigned_validation",
        )

        self.assertEqual(read.call_count, 6)


if __name__ == "__main__":
    unittest.main()
