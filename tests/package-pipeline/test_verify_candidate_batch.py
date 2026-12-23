import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from verify_candidate_batch import verify_batch


REPORT = [
    {
        "package": "ghostty",
        "status": "update",
        "selected": "v1.4.0",
        "candidate": "v1.5.0",
    },
    {
        "package": "syncthing",
        "status": "update",
        "selected": "v2.1.7",
        "candidate": "v2.1.8",
    },
]


def record(item, action, number, decision=None):
    result = {
        "package": item["package"],
        "candidate": item["candidate"],
        "action": action,
        "issue_number": number,
    }
    if decision is not None:
        result["decision"] = decision
    return result


class BatchVerificationTests(unittest.TestCase):
    def setUp(self):
        self.before = [
            record(REPORT[0], "create", None),
            record(REPORT[1], "pending", 51),
        ]
        self.writes = [
            record(REPORT[0], "created", 50, "pending"),
            record(REPORT[1], "existing", 51, "pending"),
        ]

    def reader(self, items):
        return [
            record(
                item, "pending",
                50 if item["package"] == "ghostty" else 51,
            )
            for item in items
        ]

    def test_only_newly_created_issues_are_returned(self):
        result = verify_batch(
            REPORT, self.before, self.writes,
            self.reader,
            pause=lambda _: None,
        )
        self.assertEqual(result, [{
            "package": "ghostty",
            "candidate": "v1.5.0",
            "issue_number": 50,
        }])

    def test_existing_issues_create_no_notifications(self):
        before = [
            record(item, "pending", number)
            for item, number in zip(REPORT, (50, 51))
        ]
        writes = [
            record(item, "existing", number, "pending")
            for item, number in zip(REPORT, (50, 51))
        ]

        result = verify_batch(
            REPORT, before, writes,
            self.reader,
            pause=lambda _: None,
        )
        self.assertEqual(result, [])

    def test_new_issue_history_lag_is_bounded(self):
        reads = []
        pauses = []

        def reader(items):
            reads.append(1)
            result = self.reader(items)
            if len(reads) == 1:
                result[0] = record(items[0], "create", None)
            return result

        result = verify_batch(
            REPORT, self.before, self.writes,
            reader,
            pause=pauses.append,
        )

        self.assertEqual(len(reads), 2)
        self.assertEqual(pauses, [2])
        self.assertEqual(len(result), 1)

    def test_wrong_issue_identity_fails_closed(self):
        def reader(items):
            result = self.reader(items)
            result[0] = record(items[0], "pending", 999)
            return result

        with self.assertRaisesRegex(ValueError, "identity"):
            verify_batch(
                REPORT, self.before, self.writes,
                reader,
                pause=lambda _: None,
            )

    def test_missing_write_rejected(self):
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            verify_batch(
                REPORT, self.before, self.writes[:1],
                self.reader,
                pause=lambda _: None,
            )

    def test_duplicate_write_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            verify_batch(
                REPORT, self.before,
                self.writes + [self.writes[0]],
                self.reader,
                pause=lambda _: None,
            )

    def test_unexpected_write_rejected(self):
        unexpected = record(
            REPORT[0], "created", 60, "pending"
        )
        unexpected["candidate"] = "v99.0.0"

        with self.assertRaisesRegex(ValueError, "unexpected"):
            verify_batch(
                REPORT, self.before,
                self.writes + [unexpected],
                self.reader,
                pause=lambda _: None,
            )

    def test_no_updates_requires_no_issue_reads(self):
        result = verify_batch(
            [], [], [],
            lambda _: self.fail("Unexpected GitHub read"),
        )
        self.assertEqual(result, [])


    def test_rechecks_entire_batch_on_retry(self):
        reads = []
        pauses = []

        before = [
            record(item, "create", None) for item in REPORT
        ]
        writes = [
            record(item, "created", number, "pending")
            for item, number in zip(REPORT, (50, 51))
        ]

        def reader(items):
            self.assertEqual(items, REPORT)
            reads.append(1)
            result = self.reader(items)

            if len(reads) == 1:
                result[1] = record(items[1], "create", None)
            else:
                result[0] = record(items[0], "denied", 50)

            return result

        with self.assertRaisesRegex(ValueError, "decision mismatch"):
            verify_batch(
                REPORT, before, writes, reader,
                pause=pauses.append,
            )

        self.assertEqual(len(reads), 2)
        self.assertEqual(pauses, [2])

    def test_contradiction_prevents_retry(self):
        def reader(items):
            return [
                record(items[0], "create", None),
                record(items[1], "denied", 51),
            ]

        with self.assertRaisesRegex(ValueError, "decision mismatch"):
            verify_batch(
                REPORT, self.before, self.writes, reader,
                pause=lambda _: self.fail("Unexpected retry"),
            )

    def test_exhausted_batch_fails_after_five_rounds(self):
        reads = []
        pauses = []

        def reader(items):
            reads.append(1)
            return [
                record(items[0], "create", None),
                record(items[1], "pending", 51),
            ]

        with self.assertRaisesRegex(RuntimeError, "absent after 5"):
            verify_batch(
                REPORT, self.before, self.writes,
                reader, pause=pauses.append,
            )

        self.assertEqual(len(reads), 5)
        self.assertEqual(pauses, [2] * 4)

    def test_duplicate_issue_numbers_rejected_before_reads(self):
        before = [
            self.before[0],
            record(REPORT[1], "create", None),
        ]
        writes = [
            self.writes[0],
            record(REPORT[1], "created", 50, "pending"),
        ]

        with self.assertRaisesRegex(ValueError, "Duplicate write issue number"):
            verify_batch(
                REPORT, before, writes,
                lambda _: self.fail("Unexpected read"),
            )

    def test_invalid_later_write_rejected_before_reads(self):
        writes = [
            self.writes[0],
            {**self.writes[1], "issue_number": None},
        ]

        with self.assertRaisesRegex(ValueError, "Invalid write issue"):
            verify_batch(
                REPORT, self.before, writes,
                lambda _: self.fail("Unexpected read"),
            )

    def test_api_failure_is_not_retried(self):
        def reader(items):
            raise RuntimeError("Synthetic GitHub failure")

        with self.assertRaisesRegex(RuntimeError, "Synthetic GitHub failure"):
            verify_batch(
                REPORT, self.before, self.writes, reader,
                pause=lambda _: self.fail("Unexpected retry"),
            )

    def test_incomplete_observation_is_not_retried(self):
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            verify_batch(
                REPORT, self.before, self.writes,
                lambda items: self.reader(items)[:1],
                pause=lambda _: self.fail("Unexpected retry"),
            )

    def test_postwrite_census_bounds_at_registry_scales(self):
        import json
        import tempfile
        from unittest.mock import patch

        from run_candidate_reviews import run

        for size in (10, 25, 50, 100):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as directory:
                manifest = Path(directory) / "manifest.json"

                report = [
                    {
                        **REPORT[0],
                        "package": f"family-{i}",
                    }
                    for i in range(size)
                ]

                manifest.write_text(json.dumps({
                    "packages": {
                        item["package"]: {
                            "status": "approved",
                            "auto_publish": False,
                        }
                        for item in report
                    },
                }))

                before = [
                    record(item, "create", None)
                    for item in report
                ]

                writes = [
                    record(item, "created", i, "pending")
                    for i, item in enumerate(report, start=1)
                ]

                def unrelated(number):
                    return {
                        "id": 1000 + number,
                        "number": number,
                        "title": f"Unrelated issue {number}",
                        "body": "",
                        "state": "open",
                        "labels": [],
                        "user": {"login": "T4T3Z0R"},
                    }

                inventory = []

                for i, item in enumerate(report, start=1):
                    package = item["package"]
                    candidate = item["candidate"]
                    inventory.append({
                        **unrelated(i),
                        "title": f"Package candidate: {package} @ {candidate}",
                        "body": chr(10).join([
                            "<!-- t4t3z0r:candidate-alert:v1 -->",
                            f"- Package: `{package}`",
                            f"- Candidate: `{candidate}`",
                        ]),
                        "user": {"login": "github-actions[bot]"},
                    })

                inventory.extend(
                    unrelated(i) for i in range(size + 1, 202)
                )

                self.assertEqual(len(inventory), 201)

                # Same-sized census, with the final created issue
                # absent until the fifth verification round.
                lagging = inventory[:size - 1] + inventory[size:]
                lagging.append(unrelated(202))

                self.assertEqual(len(lagging), 201)

                for delay in (0, 4):
                    requests = []
                    pauses = []

                    def api(endpoint):
                        self.assertIn("?state=all", endpoint)
                        page = int(endpoint.rsplit("&page=", 1)[1])

                        round_number = len(requests) // 3

                        self.assertEqual(
                            page, len(requests) % 3 + 1,
                        )

                        requests.append(endpoint)

                        snapshot = (
                            lagging if round_number < delay
                            else inventory
                        )

                        return snapshot[
                            (page - 1) * 100:page * 100
                        ]

                    with patch("candidate_review.DEFAULT_MANIFEST", manifest):
                        result = verify_batch(
                            report, before, writes,
                            lambda items: run(items, api),
                            pause=pauses.append,
                        )

                    self.assertEqual(result, [
                        {
                            "package": item["package"],
                            "candidate": item["candidate"],
                            "issue_number": i,
                        }
                        for i, item in enumerate(report, start=1)
                    ])

                    self.assertEqual(len(requests), 3 * (delay + 1))
                    self.assertEqual(pauses, [2] * delay)

                    print(
                        f"POSTWRITE_SCALE families={size} "
                        f"rounds={delay + 1} "
                        f"history_gets={len(requests)} "
                        f"verified={len(result)}",
                        flush=True,
                    )


if __name__ == "__main__":
    unittest.main()
