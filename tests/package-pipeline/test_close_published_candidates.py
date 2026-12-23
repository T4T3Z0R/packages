import copy
import json
import tempfile
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from close_published_candidates import apply, receipt, write_result_file

REV = "a" * 40
CANDIDATE = "b" * 40
REPO = "T4T3Z0R/packages"
ISSUE = f"repos/{REPO}/issues/26"

RECORD = {
    "issue_number": 26,
    "package": "noctalia-custom",
    "candidate": CANDIDATE,
    "selection_pr": 27,
    "selection_revision": "c" * 40,
    "decision": "close_published",
    "publication": {
        "run_id": 123,
        "attempt": 1,
        "revision": "d" * 40,
        "fingerprint": "e" * 64,
    },
}


class ClosureTests(unittest.TestCase):
    def setUp(self):
        self.issue = {
            "number": 26,
            "state": "open",
            "title": (
                "Package candidate: noctalia-custom @ "
                + CANDIDATE
            ),
            "body": f"<!-- t4t3z0r:candidate-alert:v1 -->\n- Package: `noctalia-custom`\n- Candidate: `{CANDIDATE}`",
            "user": {"login": "github-actions[bot]"},
            "labels": [{"name": "candidate:approved"}],
        }

        self.comments = []
        self.writes = []
        self.current = REV
        self.records = [copy.deepcopy(RECORD)]
        self.planner_calls = []

    def api(self, endpoint):
        if endpoint == f"repos/{REPO}/branches/main":
            return {"commit": {"sha": self.current}}

        if endpoint == ISSUE:
            return copy.deepcopy(self.issue)

        if endpoint.startswith(f"{ISSUE}/comments?"):
            return copy.deepcopy(self.comments)

        raise AssertionError(endpoint)

    def planner(self, root, api, revision, *, issue=None):
        self.planner_calls.append(None if issue is None else issue["number"])

        if self.issue["state"] == "closed":
            return []

        records = self.records

        if issue is not None:
            records = [
                item for item in records
                if item["issue_number"] == issue["number"]
            ]

        return copy.deepcopy(records)

    def mutate(self, endpoint, method, data):
        self.writes.append((endpoint, method, data))

        if endpoint == f"{ISSUE}/comments" and method == "POST":
            comment = {
                "id": len(self.comments) + 1,
                "body": data["body"],
                "user": {"login": "github-actions[bot]"},
            }
            self.comments.append(comment)
            return copy.deepcopy(comment)

        if endpoint == ISSUE and method == "PATCH":
            self.issue.update(data)
            return copy.deepcopy(self.issue)

        raise AssertionError((endpoint, method))

    def run_writer(self):
        return apply(
            ROOT, self.api, self.mutate, REV,
            planner=self.planner,
        )

    def test_verified_publication_closes_issue(self):
        results = self.run_writer()

        self.assertEqual(
            results[0]["decision"], "closed_published"
        )
        self.assertEqual(self.issue["state"], "closed")
        self.assertEqual(
            self.issue["state_reason"], "completed"
        )
        self.assertEqual(
            [method for _, method, _ in self.writes],
            ["POST", "PATCH"],
        )

    def test_second_run_is_noop(self):
        self.run_writer()
        self.writes.clear()

        self.assertEqual(self.run_writer(), [])
        self.assertEqual(self.writes, [])

    def test_existing_receipt_is_reused(self):
        _, body = receipt(RECORD)

        self.comments.append({
            "id": 1,
            "body": body,
            "user": {"login": "github-actions[bot]"},
        })

        self.run_writer()

        self.assertEqual(
            [method for _, method, _ in self.writes],
            ["PATCH"],
        )

    def test_untrusted_receipt_blocks_closure(self):
        _, body = receipt(RECORD)

        self.comments.append({
            "id": 1,
            "body": body,
            "user": {"login": "someone-else"},
        })

        with self.assertRaises(ValueError):
            self.run_writer()

        self.assertEqual(self.writes, [])

    def test_duplicate_receipts_block_closure(self):
        _, body = receipt(RECORD)

        self.comments = [
            {
                "id": number,
                "body": body,
                "user": {"login": "github-actions[bot]"},
            }
            for number in (1, 2)
        ]

        with self.assertRaises(ValueError):
            self.run_writer()

        self.assertEqual(self.writes, [])

    def test_unpublished_candidate_stays_open(self):
        self.records[0]["decision"] = "awaiting_publication"

        self.assertEqual(self.run_writer(), [])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.issue["state"], "open")

    def test_revoked_approval_blocks_closure(self):
        self.issue["labels"] = [
            {"name": "candidate:denied"}
        ]

        with self.assertRaises(ValueError):
            self.run_writer()

        self.assertEqual(self.writes, [])

    def test_moved_main_blocks_closure(self):
        self.current = "f" * 40

        with self.assertRaises(ValueError):
            self.run_writer()

        self.assertEqual(self.writes, [])

    def test_changed_evidence_after_receipt_blocks_close(self):
        original = self.mutate

        def changed(endpoint, method, data):
            result = original(endpoint, method, data)

            if method == "POST":
                self.records[0]["publication"]["attempt"] = 2

            return result

        with self.assertRaises(ValueError):
            apply(
                ROOT, self.api, changed, REV,
                planner=self.planner,
            )

        self.assertEqual(self.issue["state"], "open")
        self.assertEqual(
            [method for _, method, _ in self.writes],
            ["POST"],
        )


    def test_only_initial_plan_uses_full_issue_inventory(self):
        self.run_writer()
        self.assertEqual(self.planner_calls, [None, 26, 26])
        self.assertEqual(
            [method for _, method, _ in self.writes],
            ["POST", "PATCH"],
        )


    def test_plan_reported_once_before_writes(self):
        plans = []

        def record(plan):
            self.assertEqual(self.writes, [])
            plans.append(copy.deepcopy(plan))

        apply(ROOT, self.api, self.mutate, REV,
              planner=self.planner, on_plan=record)

        self.assertEqual(plans, [[RECORD]])
        self.assertEqual(self.planner_calls, [None, 26, 26])

    def test_plan_reporting_failure_prevents_writes(self):
        def fail(plan):
            raise OSError("Plan reporting failed")

        with self.assertRaises(OSError):
            apply(ROOT, self.api, self.mutate, REV,
                  planner=self.planner, on_plan=fail)

        self.assertEqual(self.writes, [])


    def test_insufficient_budget_defers_before_writes(self):
        with self.assertRaisesRegex(ValueError, "deferred"):
            apply(ROOT, self.api, self.mutate, REV,
                  planner=self.planner,
                  can_start=lambda: False)

        self.assertEqual(self.writes, [])
        self.assertEqual(self.issue["state"], "open")

    def test_verified_result_reported_after_readback(self):
        reported = []

        def record(results):
            self.assertEqual(self.issue["state"], "closed")
            reported.append(copy.deepcopy(results))

        result = apply(ROOT, self.api, self.mutate, REV,
                       planner=self.planner, on_result=record)

        self.assertEqual(reported, [result])


    def test_persisted_result_is_valid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            for records in ([], [RECORD]):
                write_result_file(path, records)
                self.assertEqual(json.loads(path.read_text()), records)
                self.assertTrue(path.read_bytes().endswith(b"\n"))
                self.assertFalse(path.with_suffix(".tmp").exists())

    def test_interrupted_receipt_resumes_without_duplicate(self):
        original = self.mutate

        def interrupted(endpoint, method, data):
            result = original(endpoint, method, data)
            if method == "POST":
                raise TimeoutError("Simulated lost response")
            return result

        with self.assertRaises(TimeoutError):
            apply(ROOT, self.api, interrupted, REV,
                  planner=self.planner)

        self.assertEqual(self.issue["state"], "open")
        self.assertEqual(len(self.comments), 1)

        self.writes.clear()
        self.run_writer()

        self.assertEqual(len(self.comments), 1)
        self.assertEqual(self.issue["state"], "closed")
        self.assertEqual(
            [method for _, method, _ in self.writes], ["PATCH"]
        )

    def test_budget_stop_preserves_completed_results(self):
        second = copy.deepcopy(RECORD)
        second["issue_number"] = 27
        self.records.append(second)
        reported = []

        def planner(root, api, revision, *, issue=None):
            if issue is None:
                return copy.deepcopy(self.records)
            return [copy.deepcopy(RECORD)]

        starts = iter([True, False])

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"

            def record(results):
                write_result_file(path, results)
                reported.extend(copy.deepcopy(results))

            with self.assertRaisesRegex(ValueError, "deferred"):
                apply(ROOT, self.api, self.mutate, REV,
                      planner=planner,
                      can_start=lambda: next(starts),
                      on_result=record)

            self.assertEqual(json.loads(path.read_text()), reported)
            self.assertEqual(len(reported), 1)
            self.assertEqual(reported[0]["issue_number"], 26)
            self.assertEqual(
                [method for _, method, _ in self.writes],
                ["POST", "PATCH"],
            )


if __name__ == "__main__":
    unittest.main()
