import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from selection_ci_qualification import (
    REPOSITORY,
    REPOSITORY_ID,
)
from selection_pr_eligibility import eligible, MANIFEST
from test_selection_ci_qualification import fixture as ci_fixture

BASE = "a" * 40
HEAD = "b" * 40
PACKAGE = "yazi"
SELECTED = "v0.1.0"
CANDIDATE = "v0.2.0"
BRANCH = "source-selection/issue-72-yazi"
RECIPE = "arch/yazi/PKGBUILD"


def fixture():
    repo = {
        "id": REPOSITORY_ID,
        "full_name": REPOSITORY,
    }

    before = {
        "schema_version": 1,
        "packages": {
            PACKAGE: {
                "source_ref": SELECTED,
                "status": "approved",
                "auto_publish": False,
                "recipe": RECIPE,
            },
        },
    }

    after = copy.deepcopy(before)

    after["packages"][PACKAGE]["source_ref"] = CANDIDATE

    pr = {
        "id": 100,
        "number": 74,
        "state": "open",
        "merged": False,
        "merged_at": None,
        "closed_at": None,
        "draft": True,
        "mergeable": True,
        "changed_files": 2,
        "user": {"login": "github-actions[bot]"},
        "title": f"Select {PACKAGE} candidate {CANDIDATE}",
        "head": {
            "repo": copy.deepcopy(repo),
            "ref": BRANCH,
            "sha": HEAD,
        },
        "base": {
            "repo": copy.deepcopy(repo),
            "ref": "main",
            "sha": BASE,
        },
        "body": "\n".join((
            "<!-- t4t3z0r:source-selection:v1 "
            f"issue=72 package={PACKAGE} "
            f"candidate={CANDIDATE} -->",
            "Review issue: #72",
            f"- Package: `{PACKAGE}`",
            f"- Previously selected: `{SELECTED}`",
            f"- Proposed source: `{CANDIDATE}`",
        )),
    }

    issue = {
        "id": 200,
        "number": 72,
        "state": "open",
        "user": {"login": "github-actions[bot]"},
        "title": f"Package candidate: {PACKAGE} @ {CANDIDATE}",
        "labels": [{"name": "candidate:approved"}],
        "body": "\n".join((
            "<!-- t4t3z0r:candidate-alert:v1 -->",
            f"- Package: `{PACKAGE}`",
            f"- Selected: `{SELECTED}`",
            f"- Candidate: `{CANDIDATE}`",
        )),
    }

    events = [{
        "id": 300,
        "event": "labeled",
        "actor": {"login": "T4T3Z0R"},
        "label": {"name": "candidate:approved"},
        "created_at": "2026-12-26T01:00:00Z",
    }]

    run, jobs = ci_fixture()

    run.update({
        "head_branch": BRANCH,
        "head_sha": HEAD,
        "created_at": "2026-12-26T01:05:00Z",
    })

    jobs["jobs"][0]["head_sha"] = HEAD

    return {
        "pr": pr,
        "issue": issue,
        "events": events,
        "run": run,
        "jobs": jobs,
        "main": BASE,
        "branch_head": HEAD,
        "commit": {
            "sha": HEAD,
            "parents": [{"sha": BASE}],
        },
        "before": before,
        "after": after,
        "changed_paths": [MANIFEST, RECIPE],
        "upstream": [{
            "package": PACKAGE,
            "status": "update",
            "selected": SELECTED,
            "candidate": CANDIDATE,
        }],
    }


class SelectionPREligibilityTests(unittest.TestCase):
    def test_valid_open_draft(self):
        result = eligible(**fixture())

        self.assertIsNotNone(result)

        self.assertEqual(
            result["action"],
            "source_selection_merge_review",
        )
        self.assertEqual(result["head"], HEAD)
        self.assertEqual(result["candidate"], CANDIDATE)
        self.assertEqual(result["selected"], SELECTED)
        self.assertEqual(result["pr_number"], 74)
        self.assertTrue(result["draft"])

    def test_valid_ready_pr(self):
        data = fixture()
        data["pr"]["draft"] = False

        result = eligible(**data)

        self.assertIsNotNone(result)
        self.assertFalse(result["draft"])

    def test_closed_or_merged_pr(self):
        for field, value in (
            ("state", "closed"),
            ("merged", True),
            ("merged_at", "2026-12-26T02:00:00Z"),
            ("closed_at", "2026-12-26T02:00:00Z"),
        ):
            with self.subTest(field=field):
                data = fixture()
                data["pr"][field] = value
                self.assertIsNone(eligible(**data))

    def test_untrusted_pr_identity(self):
        for field, value in (
            ("id", 0),
            ("number", True),
            ("title", "Other selection"),
            ("user", {"login": "external-user"}),
            ("mergeable", False),
            ("mergeable", None),
        ):
            with self.subTest(field=field):
                data = fixture()
                data["pr"][field] = value
                self.assertIsNone(eligible(**data))

    def test_wrong_repository_or_base(self):
        for side in ("head", "base"):
            data = fixture()

            data["pr"][side]["repo"]["id"] = 999

            self.assertIsNone(eligible(**data))

        data = fixture()
        data["pr"]["base"]["ref"] = "other"

        self.assertIsNone(eligible(**data))

    def test_stale_branch_or_main(self):
        for field in ("main", "branch_head"):
            data = fixture()
            data[field] = "c" * 40

            self.assertIsNone(eligible(**data))

    def test_ci_not_qualified(self):
        data = fixture()
        data["run"]["conclusion"] = "failure"

        self.assertIsNone(eligible(**data))

        data = fixture()
        data["jobs"]["jobs"] = []
        data["jobs"]["total_count"] = 0

        self.assertIsNone(eligible(**data))

    def test_wrong_commit_parent(self):
        data = fixture()
        data["commit"]["parents"] = [{"sha": "d" * 40}]

        self.assertIsNone(eligible(**data))

        data = fixture()

        data["commit"]["parents"].append(
            {"sha": "e" * 40}
        )

        self.assertIsNone(eligible(**data))

    def test_invalid_pr_marker(self):
        for suffix in (
            "\nReview issue: #999",
            "\n<!-- t4t3z0r:source-selection:v1 broken -->",
            "\n- Package: `other`",
        ):
            data = fixture()
            data["pr"]["body"] += suffix

            if suffix.startswith("\n- Package:"):
                # The conflicting extra package declaration
                # must also remove the expected declaration.
                data["pr"]["body"] = data["pr"]["body"].replace(
                    f"- Package: `{PACKAGE}`", ""
                )

            self.assertIsNone(eligible(**data))

    def test_issue_no_longer_approved(self):
        for labels in (
            [],
            [{"name": "candidate:denied"}],
            [{"name": "candidate:postponed"}],
            [
                {"name": "candidate:approved"},
                {"name": "candidate:pinned"},
            ],
        ):
            data = fixture()
            data["issue"]["labels"] = labels

            self.assertIsNone(eligible(**data))

        data = fixture()
        data["issue"]["state"] = "closed"

        self.assertIsNone(eligible(**data))

    def test_missing_or_forged_owner_approval(self):
        data = fixture()
        data["events"] = []

        self.assertIsNone(eligible(**data))

        data = fixture()
        data["events"][0]["actor"]["login"] = "external-user"

        self.assertIsNone(eligible(**data))

    def test_revoked_approval(self):
        data = fixture()

        event = copy.deepcopy(data["events"][0])
        event.update({
            "id": 301,
            "event": "unlabeled",
            "created_at": "2026-12-26T01:04:00Z",
        })

        data["events"].append(event)

        self.assertIsNone(eligible(**data))

    def test_approval_after_ci_requires_fresh_qualification(self):
        data = fixture()

        data["events"][0]["created_at"] = (
            "2026-12-26T01:10:00Z"
        )

        self.assertIsNone(eligible(**data))

    def test_unrelated_manifest_changes(self):
        data = fixture()

        data["after"]["unexpected"] = True

        self.assertIsNone(eligible(**data))

        data = fixture()

        data["after"]["packages"][PACKAGE]["auto_publish"] = True

        self.assertIsNone(eligible(**data))

    def test_wrong_source_transition(self):
        data = fixture()

        data["after"]["packages"][PACKAGE]["source_ref"] = "v9.9.9"

        self.assertIsNone(eligible(**data))

    def test_unauthorized_tree_changes(self):
        for paths in (
            [MANIFEST],
            [MANIFEST, RECIPE, ".github/workflows/test-package-pipeline.yml"],
            [MANIFEST, RECIPE, RECIPE],
        ):
            data = fixture()
            data["changed_paths"] = paths

            self.assertIsNone(eligible(**data))

    def test_inconsistent_changed_file_count(self):
        data = fixture()
        data["pr"]["changed_files"] = 3

        self.assertIsNone(eligible(**data))

    def test_superseded_upstream(self):
        for field, value in (
            ("candidate", "v0.3.0"),
            ("selected", "v0.0.1"),
            ("status", "blocked"),
            ("status", "current"),
        ):
            data = fixture()
            data["upstream"][0][field] = value

            self.assertIsNone(eligible(**data))

    def test_missing_or_ambiguous_upstream(self):
        data = fixture()
        data["upstream"] = []

        self.assertIsNone(eligible(**data))

        data = fixture()

        data["upstream"].append(
            copy.deepcopy(data["upstream"][0])
        )

        self.assertIsNone(eligible(**data))

    def test_newly_qualified_head(self):
        data = fixture()

        changed = "f" * 40

        data["branch_head"] = changed
        data["pr"]["head"]["sha"] = changed
        data["commit"]["sha"] = changed

        self.assertIsNone(eligible(**data))

        data["run"]["head_sha"] = changed
        data["jobs"]["jobs"][0]["head_sha"] = changed

        result = eligible(**data)

        self.assertIsNotNone(result)
        self.assertEqual(result["head"], changed)

    def test_malformed_snapshot(self):
        for name in (
            "pr", "issue", "events", "commit",
            "before", "after", "run", "jobs",
            "upstream", "changed_paths",
        ):
            data = fixture()
            data[name] = None

            self.assertIsNone(eligible(**data))


if __name__ == "__main__":
    unittest.main()
