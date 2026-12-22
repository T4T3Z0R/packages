import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from create_candidate_issue import create_if_missing

PROPOSAL = {
    "package": "ghostty",
    "selected": "v1.4.0",
    "candidate": "v1.5.0",
    "title": "Package candidate: ghostty @ v1.5.0",
    "body": "<!-- t4t3z0r:candidate-alert:v1 -->\n- Package: `ghostty`\n- Candidate: `v1.5.0`",
}


def issue(number=42, labels=None, state="open"):
    return {
        "user": {"login": "github-actions[bot]"},
        "body": "<!-- t4t3z0r:candidate-alert:v1 -->\n- Package: `ghostty`\n- Candidate: `v1.5.0`",
        "id": 1000 + number,
        "number": number,
        "title": PROPOSAL["title"],
        "state": state,
        "labels": labels if labels is not None else [],
    }


def reader(issues):
    def api(endpoint):
        if "?state=all" in endpoint:
            return issues
        return next(
            item for item in issues
            if endpoint.endswith(f"/issues/{item['number']}")
        )
    return api


class CandidateCreationTests(unittest.TestCase):
    def test_missing_issue_created(self):
        writes = []

        def create(title, body):
            writes.append((title, body))
            return issue()

        result = create_if_missing(
            PROPOSAL, lambda _: [], create
        )

        self.assertEqual(result["action"], "created")
        self.assertEqual(result["issue_number"], 42)
        self.assertEqual(len(writes), 1)

    def test_pending_issue_not_created_twice(self):
        writes = []

        result = create_if_missing(
            PROPOSAL,
            reader([issue()]),
            lambda *args: writes.append(args),
        )

        self.assertEqual(result["action"], "existing")
        self.assertEqual(result["decision"], "pending")
        self.assertEqual(writes, [])

    def test_denied_issue_not_recreated(self):
        result = create_if_missing(
            PROPOSAL,
            reader([
                issue(labels=["candidate:denied"], state="closed")
            ]),
            lambda *args: self.fail("Unexpected write"),
        )
        self.assertEqual(result["decision"], "denied")

    def test_postponed_issue_not_recreated(self):
        result = create_if_missing(
            PROPOSAL,
            reader([
                issue(labels=["candidate:postponed"])
            ]),
            lambda *args: self.fail("Unexpected write"),
        )
        self.assertEqual(result["decision"], "postponed")

    def test_approved_issue_not_recreated(self):
        result = create_if_missing(
            PROPOSAL,
            reader([
                issue(labels=["candidate:approved"])
            ]),
            lambda *args: self.fail("Unexpected write"),
        )
        self.assertEqual(result["decision"], "approved")

    def test_pinned_issue_not_recreated(self):
        result = create_if_missing(
            PROPOSAL,
            reader([
                issue(labels=["candidate:pinned"])
            ]),
            lambda *args: self.fail("Unexpected write"),
        )
        self.assertEqual(result["decision"], "pinned")

    def test_duplicate_history_blocks_write(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            create_if_missing(
                PROPOSAL,
                lambda _: [issue(42), issue(43)],
                lambda *args: self.fail("Unexpected write"),
            )

    def test_api_failure_blocks_write(self):
        def api(_):
            raise RuntimeError("GitHub unavailable")

        with self.assertRaises(RuntimeError):
            create_if_missing(
                PROPOSAL,
                api,
                lambda *args: self.fail("Unexpected write"),
            )

    def test_invalid_proposal_blocks_write(self):
        broken = dict(PROPOSAL)
        broken["title"] = "Unexpected title"

        with self.assertRaises(ValueError):
            create_if_missing(
                broken,
                lambda _: [],
                lambda *args: self.fail("Unexpected write"),
            )

    def test_created_issue_identity_verified(self):
        with self.assertRaisesRegex(ValueError, "mismatch"):
            create_if_missing(
                PROPOSAL,
                lambda _: [],
                lambda title, body: {
                    **issue(),
                    "title": "Wrong issue",
                },
            )

    def test_created_pr_rejected(self):
        with self.assertRaises(ValueError):
            create_if_missing(
                PROPOSAL,
                lambda _: [],
                lambda title, body: {
                    **issue(),
                    "pull_request": {"url": "example"},
                },
            )

    def test_closed_created_issue_rejected(self):
        with self.assertRaises(ValueError):
            create_if_missing(
                PROPOSAL,
                lambda _: [],
                lambda title, body: issue(state="closed"),
            )

    def test_invalid_history_blocks_write(self):
        with self.assertRaises(ValueError):
            create_if_missing(
                PROPOSAL,
                lambda _: {"items": []},
                lambda *args: self.fail("Unexpected write"),
            )


    def test_confirmed_creation_updates_shared_census(self):
        history = []
        writes = []

        def create(title, body):
            writes.append(title)
            return issue()

        result = create_if_missing(
            PROPOSAL, reader(history), create,
            history=history,
        )
        self.assertEqual(result["action"], "created")
        self.assertEqual(history, [issue()])

        result = create_if_missing(
            PROPOSAL, reader(history),
            lambda *args: self.fail("Duplicate write"),
            history=history,
        )
        self.assertEqual(result["action"], "existing")
        self.assertEqual(len(writes), 1)

    def test_created_identity_cannot_overlap_census(self):
        unrelated = {
            **issue(43),
            "id": issue()["id"],
            "title": "Unrelated issue",
            "body": "",
        }
        history = [unrelated]

        with self.assertRaisesRegex(ValueError, "overlaps"):
            create_if_missing(
                PROPOSAL, reader(history),
                lambda *args: issue(),
                history=history,
            )

        self.assertEqual(history, [unrelated])


if __name__ == "__main__":
    unittest.main()
