import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from run_candidate_reviews import run


REPORT = [{
    "package": "ghostty",
    "status": "update",
    "selected": "v1.4.0",
    "candidate": "v1.5.0",
}]


def issue():
    return {
        "user": {"login": "github-actions[bot]"},
        "body": "<!-- t4t3z0r:candidate-alert:v1 -->\n- Package: `ghostty`\n- Candidate: `v1.5.0`",
        "id": 1042,
        "number": 42,
        "title": "Package candidate: ghostty @ v1.5.0",
        "state": "open",
        "labels": [],
    }


class CandidateRunnerTests(unittest.TestCase):
    def test_read_only_default(self):
        result = run(REPORT, lambda _: [])
        self.assertEqual(result[0]["action"], "create")

    def test_read_only_never_calls_writer(self):
        def forbidden(*args):
            self.fail("Unexpected write")

        result = run(
            REPORT, lambda _: [],
            creator=forbidden,
        )
        self.assertEqual(result[0]["action"], "create")

    def test_existing_review(self):
        result = run(REPORT, lambda _: [issue()])
        self.assertEqual(result[0]["action"], "pending")

    def test_explicit_creation(self):
        writes = []

        def creator(title, body):
            writes.append((title, body))
            return {**issue(), "body": body}

        result = run(
            REPORT,
            lambda _: [],
            creator=creator,
            allow_create=True,
        )
        self.assertEqual(result[0]["action"], "created")
        self.assertEqual(len(writes), 1)

    def test_existing_review_blocks_creation(self):
        result = run(
            REPORT,
            lambda endpoint: (
                issue() if endpoint.endswith("/issues/42") else [issue()]
            ),
            creator=lambda *args: self.fail(
                "Unexpected write"
            ),
            allow_create=True,
        )
        self.assertEqual(result[0]["action"], "existing")

    def test_creation_requires_writer(self):
        with self.assertRaises(ValueError):
            run(
                REPORT,
                lambda _: [],
                allow_create=True,
            )

    def test_api_failure_blocks_creation(self):
        def api(_):
            raise RuntimeError("GitHub unavailable")

        with self.assertRaises(RuntimeError):
            run(
                REPORT,
                api,
                creator=lambda *args: self.fail(
                    "Unexpected write"
                ),
                allow_create=True,
            )

    def test_unchanged_report(self):
        report = [{
            **REPORT[0],
            "status": "unchanged",
            "candidate": "v1.4.0",
        }]
        self.assertEqual(run(report, lambda _: []), [])

    def test_duplicate_report_fails(self):
        with self.assertRaises(ValueError):
            run(REPORT + REPORT, lambda _: [])


    def test_creation_census_request_bounds_at_registry_scales(self):
        import json
        import tempfile
        from unittest.mock import patch

        for size in (10, 25, 50, 100):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as directory:
                manifest = Path(directory) / "manifest.json"

                report = [
                    {**REPORT[0], "package": f"family-{i}"}
                    for i in range(size)
                ]

                manifest.write_text(json.dumps({
                    "packages": {
                        row["package"]: {
                            "status": "approved",
                            "auto_publish": False,
                        }
                        for row in report
                    },
                }))

                inventory = [
                    {
                        **issue(),
                        "id": 1000 + i,
                        "number": i,
                        "title": f"Unrelated issue {i}",
                        "body": "",
                    }
                    for i in range(1, 202)
                ]

                requests = []
                writes = []

                def api(endpoint):
                    requests.append(endpoint)
                    self.assertIn("?state=all", endpoint)
                    page = int(endpoint.rsplit("&page=", 1)[1])
                    return inventory[(page - 1) * 100:page * 100]

                def creator(title, body):
                    writes.append(title)
                    number = 1000 + len(writes)
                    return {
                        **issue(),
                        "id": 10000 + number,
                        "number": number,
                        "title": title,
                        "body": body,
                    }

                with patch("candidate_review.DEFAULT_MANIFEST", manifest):
                    result = run(
                        report, api, creator=creator,
                        allow_create=True,
                    )

                self.assertEqual(len(result), size)
                self.assertEqual(len(writes), size)
                self.assertEqual(len(set(writes)), size)
                self.assertEqual(len(requests), 3)
                self.assertTrue(all(row["action"] == "created" for row in result))

                print(
                    f"ISSUE_CENSUS_SCALE families={size} "
                    f"history_gets={len(requests)} "
                    f"confirmed_creates={len(writes)}",
                    flush=True,
                )

    def test_changed_existing_decision_fails_closed(self):
        requests = []

        def api(endpoint):
            requests.append(endpoint)
            if endpoint.endswith("/issues/42"):
                return {**issue(), "labels": ["candidate:denied"]}
            return [issue()]

        with self.assertRaisesRegex(ValueError, "decision changed"):
            run(
                REPORT, api,
                creator=lambda *args: self.fail("Unexpected mutation"),
                allow_create=True,
            )

        self.assertEqual(len(requests), 2)

    def test_renamed_candidate_remains_covered(self):
        renamed = {**issue(), "title": "Renamed by owner"}

        result = run(
            REPORT,
            lambda endpoint: (
                renamed if endpoint.endswith("/issues/42") else [renamed]
            ),
            creator=lambda *args: self.fail("Duplicate creation"),
            allow_create=True,
        )

        self.assertEqual(result[0]["action"], "existing")
        self.assertEqual(result[0]["issue_number"], 42)

    def test_empty_batches_require_no_history_reads(self):
        def forbidden(*args):
            self.fail("Unexpected GitHub operation")

        self.assertEqual(run([], forbidden), [])

        self.assertEqual(
            run([], forbidden, creator=forbidden, allow_create=True),
            [],
        )


if __name__ == "__main__":
    unittest.main()
