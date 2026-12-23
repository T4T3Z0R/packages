import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))
from run_candidate_reviews import run
from select_candidate_write import select

OLD = "e1eae81a56be8b5487dc77a29616afa568fb57b7"
NEW = "ee6f3044d09f83f21a32aead8dac2bc2a32e7fcb"
REPORT = [
    {"package": "ghostty", "status": "unchanged",
     "selected": "v1.4.0", "candidate": "v1.4.0"},
    {"package": "wezterm", "status": "update",
     "selected": OLD, "candidate": NEW},
]


def issue_reader(test, issues, requests):
    def api(endpoint):
        requests.append(endpoint)
        if endpoint == (
            "repos/T4T3Z0R/packages/issues?state=all"
            "&sort=created&direction=asc&per_page=100&page=1"
        ):
            return list(issues)
        if endpoint == "repos/T4T3Z0R/packages/issues/42":
            return next(item for item in issues if item["number"] == 42)
        test.fail(f"Unexpected API endpoint: {endpoint}")
    return api


class CandidateWriteSelectionTests(unittest.TestCase):
    def test_exact_candidate_selected(self):
        self.assertEqual(select(REPORT, "wezterm", NEW), [REPORT[1]])

    def test_migrated_packages_are_selectable(self):
        cases = {
            "gameshell": ("a" * 40, "b" * 40),
            "noctalia-custom": ("a" * 40, "b" * 40),
            "noctalia-greeter-t4t3z0r": (
                "v1.7.1", "v1.7.2"
            ),
        }

        for package, (old, new) in cases.items():
            with self.subTest(package=package):
                item = {
                    "package": package,
                    "status": "update",
                    "selected": old,
                    "candidate": new,
                }
                self.assertEqual(
                    select([item], package, new),
                    [item],
                )

    def test_stale_candidate_rejected(self):
        with self.assertRaisesRegex(ValueError, "no longer current"):
            select(REPORT, "wezterm", "a" * 40)

    def test_unchanged_package_rejected(self):
        with self.assertRaisesRegex(ValueError, "no actionable update"):
            select(REPORT, "ghostty", "v1.4.0")

    def test_unknown_package_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            select(REPORT, "unregistered-package", NEW)

    def test_unsafe_reference_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid"):
            select(REPORT, "wezterm", "main;echo wrong")

    def test_malformed_report_rejected(self):
        with self.assertRaises(ValueError):
            select({"packages": REPORT}, "wezterm", NEW)

    def test_duplicate_package_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            select(REPORT + [REPORT[1]], "wezterm", NEW)

    def test_other_updates_not_selected(self):
        other = {**REPORT[0], "status": "update",
                 "candidate": "v1.5.0"}
        self.assertEqual(
            select([other, REPORT[1]], "wezterm", NEW), [REPORT[1]]
        )

    def test_second_pass_reuses_created_issue(self):
        issues = []
        writes = []

        def creator(title, body):
            writes.append((title, body))
            issue = {"id": 1042, "number": 42, "title": title,
                     "state": "open", "labels": [], "body": body,
                     "user": {"login": "github-actions[bot]"}}
            issues.append(issue)
            return issue

        selected = select(REPORT, "wezterm", NEW)
        requests = []
        api = issue_reader(self, issues, requests)
        first = run(selected, api, creator=creator, allow_create=True)
        second = run(selected, api, creator=creator, allow_create=True)
        self.assertEqual(len(requests), 3)
        self.assertEqual(requests[0], requests[1])
        self.assertEqual(requests[2], "repos/T4T3Z0R/packages/issues/42")
        self.assertEqual(first[0]["action"], "created")
        self.assertEqual(first[0]["issue_number"], 42)
        self.assertEqual(second[0]["action"], "existing")
        self.assertEqual(second[0]["decision"], "pending")
        self.assertEqual(second[0]["issue_number"], 42)
        self.assertEqual(len(writes), 1)

    def test_existing_denial_prevents_write(self):
        selected = select(REPORT, "wezterm", NEW)
        history = [{"id": 1042, "number": 42,
                    "title": f"Package candidate: wezterm @ {NEW}",
                    "state": "closed",
                    "user": {"login": "github-actions[bot]"},
                    "body": f"<!-- t4t3z0r:candidate-alert:v1 -->\n- Package: `wezterm`\n- Candidate: `{NEW}`",
                    "labels": [{"name": "candidate:denied"}]}]

        def forbidden(*args):
            self.fail("Unexpected GitHub write")

        requests = []
        result = run(
            selected, issue_reader(self, history, requests),
            creator=forbidden, allow_create=True,
        )
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[1], "repos/T4T3Z0R/packages/issues/42")
        self.assertEqual(result[0]["action"], "existing")
        self.assertEqual(result[0]["decision"], "denied")


if __name__ == "__main__":
    unittest.main()
