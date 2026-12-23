import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from github_validation_history import (
    HistoryBudget,
    fetch_pages,
    run_artifacts,
    run_attempt_evidence,
    validation_runs,
)


class HistoryReaderTests(unittest.TestCase):
    def test_empty_collection(self):
        calls = []

        def api(url):
            calls.append(url)
            return {"total_count": 0, "workflow_runs": []}

        self.assertEqual(
            fetch_pages(api, "example", "workflow_runs"),
            [],
        )
        self.assertEqual(len(calls), 1)

    def test_single_page(self):
        result = fetch_pages(
            lambda url: {
                "total_count": 2,
                "jobs": [{"id": 1}, {"id": 2}],
            },
            "example",
            "jobs",
        )
        self.assertEqual(len(result), 2)

    def test_multiple_pages(self):
        calls = []

        def api(url):
            calls.append(url)
            if "&page=1" in url:
                return {
                    "total_count": 101,
                    "jobs": [{"id": i + 1} for i in range(100)],
                }
            return {
                "total_count": 101,
                "jobs": [{"id": 101}],
            }

        result = fetch_pages(api, "example", "jobs")
        self.assertEqual(len(result), 101)
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].endswith("&page=1"))
        self.assertTrue(calls[1].endswith("&page=2"))
        self.assertEqual(
            [item["id"] for item in result],
            list(range(1, 102)),
        )

    def test_overlapping_pages_rejected(self):
        def api(url):
            if url.endswith("&page=1"):
                return {
                    "total_count": 101,
                    "jobs": [
                        {"id": i + 1} for i in range(100)
                    ],
                }

            return {
                "total_count": 101,
                "jobs": [{"id": 100}],
            }

        with self.assertRaisesRegex(
            ValueError, "Overlapping"
        ):
            fetch_pages(api, "example", "jobs")

    def test_missing_record_identity_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "identity"
        ):
            fetch_pages(
                lambda url: {
                    "total_count": 1,
                    "jobs": [{}],
                },
                "example",
                "jobs",
            )

    def test_truncated_page_rejected(self):
        with self.assertRaises(ValueError):
            fetch_pages(
                lambda url: {
                    "total_count": 3,
                    "jobs": [{"id": 1}],
                },
                "example",
                "jobs",
            )

    def test_count_change_rejected(self):
        def api(url):
            if "&page=1" in url:
                return {
                    "total_count": 101,
                    "jobs": [{"id": i + 1} for i in range(100)],
                }
            return {
                "total_count": 102,
                "jobs": [{}],
            }

        with self.assertRaises(ValueError):
            fetch_pages(api, "example", "jobs")

    def test_invalid_response_rejected(self):
        with self.assertRaises(ValueError):
            fetch_pages(
                lambda url: {"jobs": []},
                "example",
                "jobs",
            )

    def test_api_failure_propagates(self):
        def api(url):
            raise RuntimeError("GitHub unavailable")

        with self.assertRaises(RuntimeError):
            fetch_pages(api, "example", "jobs")

    def test_unsupported_package_rejected(self):
        with self.assertRaises(ValueError):
            validation_runs(
                lambda url: None,
                "T4T3Z0R/packages",
                "unregistered-package",
            )

    def test_correct_workflow_endpoint(self):
        calls = []

        def api(url):
            calls.append(url)
            return {
                "total_count": 0,
                "workflow_runs": [],
            }

        validation_runs(
            api, "T4T3Z0R/packages", "wezterm"
        )

        self.assertIn(
            "/publish-wezterm.yml/runs"
            "?event=workflow_dispatch",
            calls[0],
        )

    def test_attempt_reader_uses_exact_attempt(self):
        calls = []

        def api(url):
            calls.append(url)
            if url.endswith("/attempts/2"):
                return {"id": 123, "run_attempt": 2}
            if "/attempts/2/jobs?" in url:
                return {
                    "total_count": 1,
                    "jobs": [
                        {"id": 21, "run_id": 123, "run_attempt": 2}
                    ],
                }
            raise AssertionError(url)

        result, jobs = run_attempt_evidence(
            api, "T4T3Z0R/packages", 123, 2
        )

        self.assertEqual(result["run_attempt"], 2)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(len(calls), 2)
        self.assertTrue(
            calls[1].endswith(
                "/attempts/2/jobs?per_page=100&page=1"
            )
        )

    def test_attempt_reader_rejects_wrong_identity(self):
        def api(url):
            return {"id": 123, "run_attempt": 1}

        with self.assertRaisesRegex(ValueError, "identity"):
            run_attempt_evidence(
                api, "T4T3Z0R/packages", 123, 2
            )

    def test_attempt_reader_rejects_foreign_job(self):
        def api(url):
            if url.endswith("/attempts/2"):
                return {"id": 123, "run_attempt": 2}
            return {
                "total_count": 1,
                "jobs": [{"id": 21, "run_id": 999}],
            }

        with self.assertRaisesRegex(ValueError, "another workflow"):
            run_attempt_evidence(
                api, "T4T3Z0R/packages", 123, 2
            )

    def test_attempt_reader_propagates_api_failure(self):
        def api(url):
            raise RuntimeError("GitHub unavailable")

        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            run_attempt_evidence(
                api, "T4T3Z0R/packages", 123, 2
            )

    def test_run_artifacts_uses_complete_collection(self):
        calls = []

        def api(url):
            calls.append(url)
            return {
                "total_count": 1,
                "artifacts": [{"id": 31}],
            }

        artifacts = run_artifacts(
            api, "T4T3Z0R/packages", 123
        )

        self.assertEqual(artifacts, [{"id": 31}])
        self.assertEqual(len(calls), 1)
        self.assertTrue(
            calls[0].endswith(
                "/runs/123/artifacts?per_page=100&page=1"
            )
        )

class HistoryBudgetTests(unittest.TestCase):
    def test_request_limit_counts_actual_calls(self):
        calls = []

        def transport(endpoint, *, timeout):
            calls.append((endpoint, timeout))
            return {}

        api = HistoryBudget(transport, max_requests=2)
        api("one")
        api("two")

        with self.assertRaisesRegex(ValueError, "manual review"):
            api("three")

        self.assertEqual(api.requests, 2)
        self.assertEqual(len(calls), 2)

    def test_deadline_caps_request_timeout(self):
        now = [0]
        calls = []

        def transport(endpoint, *, timeout):
            calls.append(timeout)
            return {}

        api = HistoryBudget(transport, seconds=10,
                            clock=lambda: now[0])
        now[0] = 8
        api("one")
        self.assertEqual(calls, [2])

        now[0] = 10
        with self.assertRaisesRegex(ValueError, "manual review"):
            api("two")

        self.assertEqual(api.requests, 1)

    def test_late_response_is_not_accepted(self):
        now = [0]

        def transport(endpoint, *, timeout):
            now[0] = 11
            return {}

        api = HistoryBudget(transport, seconds=10,
                            clock=lambda: now[0])

        with self.assertRaisesRegex(ValueError, "manual review"):
            api("one")

    def test_failed_requests_consume_budget(self):
        def transport(endpoint, *, timeout):
            raise RuntimeError("Unavailable")

        api = HistoryBudget(transport, max_requests=1)

        with self.assertRaises(RuntimeError):
            api("one")

        with self.assertRaisesRegex(ValueError, "manual review"):
            api("two")


class SharedBudgetTests(unittest.TestCase):
    def test_transports_share_request_allocation(self):
        calls = []

        def transport(endpoint, *, timeout):
            calls.append(endpoint)
            return {}

        api = HistoryBudget(transport, max_requests=2)

        api("read")
        api.invoke(transport, "other")
        self.assertFalse(api.can_start(requests=1, seconds=1))

        with self.assertRaisesRegex(ValueError, "manual review"):
            api("excess")

        self.assertEqual(calls, ["read", "other"])


class EvaluationBudgetTests(unittest.TestCase):
    def test_partial_pagination_cannot_return_complete_result(self):
        calls = []

        def transport(endpoint, *, timeout):
            calls.append(endpoint)
            return {
                "total_count": 101,
                "jobs": [{"id": i + 1} for i in range(100)],
            }

        api = HistoryBudget(transport, max_requests=1)

        with self.assertRaisesRegex(ValueError, "manual review"):
            fetch_pages(api, "example", "jobs")

        self.assertEqual(len(calls), 1)

    def test_evaluations_share_budget(self):
        from evaluate_validation import evaluate, REPOSITORY

        calls = []

        def transport(endpoint, *, timeout):
            calls.append(endpoint)
            return {"total_count": 0, "workflow_runs": []}

        api = HistoryBudget(transport, max_requests=1)

        def run():
            return evaluate(
                api, REPOSITORY, "wezterm", "a" * 64,
                lambda sha, name: None,
            )

        self.assertEqual(run()["decision"], "needs_validation")

        with self.assertRaisesRegex(ValueError, "manual review"):
            run()

        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
