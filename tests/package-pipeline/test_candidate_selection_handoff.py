import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from candidate_selection_handoff import plan, pull_history

def fixture(package="ghostty", selected="v1.4.0", candidate="v1.4.1"):
    body = "\n".join((
        "## Upstream package candidate",
        "",
        "<!-- t4t3z0r:candidate-alert:v1 -->",
        "",
        f"- Package: `{package}`",
        f"- Selected: `{selected}`",
        f"- Candidate: `{candidate}`",
    ))
    issue = {
        "number": 42,
        "id": 424242,
        "state": "open",
        "title": f"Package candidate: {package} @ {candidate}",
        "body": body,
        "user": {"login": "github-actions[bot]"},
        "labels": [{"name": "candidate:approved"}],
    }
    event = {
        "action": "labeled",
        "repository": {"full_name": "T4T3Z0R/packages"},
        "sender": {"login": "T4T3Z0R"},
        "label": {"name": "candidate:approved"},
        "issue": copy.deepcopy(issue),
    }
    manifest = {"packages": {
        package: {
            "status": "approved",
            "auto_publish": False,
            "source_ref": selected,
        },
    }}
    upstream = [{
        "package": package,
        "status": "update",
        "selected": selected,
        "candidate": candidate,
    }]
    return event, issue, upstream, manifest


class HandoffTests(unittest.TestCase):
    def test_all_fixed_recipes_are_eligible(self):
        for package, selected, candidate in (
            ("ghostty", "v1.4.0", "v1.4.1"),
            ("keepassxc", "2.8.0", "2.8.1"),
            ("syncthing", "v2.1.7", "v2.1.8"),
            ("moonlight-qt", "v6.2.0", "v9.9.9"),
            ("yazi", "v26.9.1", "v99.9.9"),
            ("broot", "v1.62.0", "v99.9.9"),
            ("wezterm", "a" * 40, "b" * 40),
        ):
            with self.subTest(package=package):
                e, issue, upstream, m = fixture(
                    package, selected, candidate
                )
                result = plan(e, issue, upstream, [], m)
                self.assertEqual(result["status"], "fixed_pr_ready")
                self.assertFalse(result["pr_created"])
                self.assertFalse(result["validation_dispatched"])
                self.assertFalse(result["publication_authorized"])
                self.assertEqual(
                    result["branch"],
                    f"source-selection/issue-42-{package}",
                )

    def test_three_generated_recipes_are_eligible(self):
        for package, selected, candidate in (
            ("gameshell", "a" * 40, "b" * 40),
            ("noctalia-custom", "a" * 40, "b" * 40),
        ):
            with self.subTest(package=package):
                e, issue, upstream, m = fixture(
                    package, selected, candidate
                )
                result = plan(e, issue, upstream, [], m)
                self.assertEqual(result["status"], "template_pr_ready")
                self.assertFalse(result["pr_created"])

    def test_greeter_handoff_resolves_the_exact_signed_annotated_tag(self):
        package = "noctalia-greeter-t4t3z0r"
        event, issue, upstream, manifest = fixture(package, "v1.7.1", "v1.7.2")
        manifest["packages"][package]["upstream"] = "noctalia-dev/noctalia-greeter"
        base = "https://api.github.com/repos/noctalia-dev/noctalia-greeter/git"
        tag_object, commit = "a" * 40, "b" * 40
        ref = {"ref": "refs/tags/v1.7.2", "object": {"type": "tag", "sha": tag_object}}
        tag = {"tag": "v1.7.2", "sha": tag_object, "object": {"type": "commit", "sha": commit},
               "verification": {"verified": True, "reason": "valid"}}
        routes = {f"{base}/ref/tags/v1.7.2": ref, f"{base}/tags/{tag_object}": tag}
        args = (event, issue, upstream, [], manifest)
        result = plan(*args, fetch=routes.__getitem__)
        self.assertEqual((result["source_tag_object"], result["source_commit"]), (tag_object, commit))
        tag["verification"]["verified"] = False
        with self.assertRaisesRegex(ValueError, "signature"):
            plan(*args, fetch=routes.__getitem__)
        ref["object"]["type"] = "commit"
        with self.assertRaisesRegex(ValueError, "annotated"):
            plan(*args, fetch=routes.__getitem__)

    def test_already_selected_legacy_approval_is_noop(self):
        e, issue, upstream, m = fixture(
            "wezterm", "a" * 40, "ee6f3044d09f83f21a32aead8dac2bc2a32e7fcb"
        )
        m["packages"]["wezterm"]["source_ref"] = "ee6f3044d09f83f21a32aead8dac2bc2a32e7fcb"
        issue.update(id=6550654489, number=16, body=issue["body"].replace("<!-- t4t3z0r:candidate-alert:v1 -->", ""))
        e["issue"] = copy.deepcopy(issue)
        result = plan(e, issue, upstream, [], m)
        self.assertEqual(result["status"], "already_selected")

    def test_existing_selection_pr_blocks_recreation(self):
        e, issue, upstream, m = fixture()
        pr = {
            "id": 99,
            "number": 18,
            "state": "closed",
            "merged_at": "2026-11-23T00:00:00Z",
            "user": {"login": "github-actions[bot]"},
            "base": {"ref": "main", "repo": {"id": 1345506543}},
            "head": {"ref": "source-selection/issue-42-ghostty", "repo": {"id": 1345506543}},
            "body": "<!-- t4t3z0r:source-selection:v1 issue=42 package=ghostty candidate=v1.4.1 -->\nReview issue: #42\n",
        }
        result = plan(e, issue, upstream, [pr], m)
        self.assertEqual(result["status"], "existing_selection_pr")
        self.assertTrue(result["pr_merged"])

    def test_foreign_or_untrusted_pr_cannot_suppress_selection(self):
        e, issue, upstream, m = fixture()
        pr = {
            "id": 99, "number": 18, "state": "open",
            "user": {"login": "github-actions[bot]"},
            "base": {"ref": "main", "repo": {"id": 1345506543}},
            "head": {"ref": "source-selection/issue-42-ghostty", "repo": {"id": 1345506543}},
            "body": "<!-- t4t3z0r:source-selection:v1 issue=42 package=ghostty candidate=v1.4.1 -->\nReview issue: #42",
        }
        for change in (lambda p: p["head"]["repo"].update(id=111),
                       lambda p: p["user"].update(login="stranger"),
                       lambda p: p["base"]["repo"].update(id=111)):
            with self.subTest(change=change):
                foreign = copy.deepcopy(pr)
                change(foreign)
                self.assertEqual(plan(e, issue, upstream, [foreign], m)["status"], "fixed_pr_ready")
        for change in (lambda p: p.update(body="Review issue: #42"),
                       lambda p: p["head"].update(ref="wrong-branch"),
                       lambda p: p.update(body=p["body"] + "\nReview issue: #43")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                invalid = copy.deepcopy(pr)
                change(invalid)
                plan(e, issue, upstream, [invalid], m)

    def test_exact_legacy_manual_pr_reuse_does_not_authorize_markerless_issue(self):
        candidate = "ee6f3044d09f83f21a32aead8dac2bc2a32e7fcb"
        e, issue, upstream, m = fixture("wezterm", "a" * 40, candidate)
        issue.update(id=6550654489, number=16)
        e["issue"] = copy.deepcopy(issue)
        pr = {"id": 5446112089, "number": 18, "state": "closed", "merged_at": "2026-11-23T02:38:45Z",
              "user": {"login": "T4T3Z0R"},
              "base": {"ref": "main", "repo": {"id": 1345506543}},
              "head": {"ref": "feature/wezterm-approved-source-selection", "repo": {"id": 1345506543}},
              "body": "Review issue: #16"}
        self.assertEqual(plan(e, issue, upstream, [pr], m)["pr_number"], 18)
        with self.assertRaises(ValueError):
            plan(e, issue, upstream, [dict(pr, id=5446112090)], m)
        issue["body"] = issue["body"].replace("<!-- t4t3z0r:candidate-alert:v1 -->", "")
        e["issue"] = copy.deepcopy(issue)
        with self.assertRaises(ValueError):
            plan(e, issue, upstream, [pr], m)

    def test_stale_or_changed_inputs_fail_closed(self):
        changes = (
            lambda e, i, u, m: e["sender"].update(login="stranger"),
            lambda e, i, u, m: i.update(id=999),
            lambda e, i, u, m: i.update(body="edited"),
            lambda e, i, u, m: i.update(labels=[]),
            lambda e, i, u, m: i["labels"].append(
                {"name": "candidate:denied"}
            ),
            lambda e, i, u, m: u[0].update(candidate="v9.9.9"),
            lambda e, i, u, m: u[0].update(status="blocked"),
            lambda e, i, u, m: m["packages"]["ghostty"].update(
                auto_publish=True
            ),
        )
        for index, modify in enumerate(changes):
            with self.subTest(index=index):
                e, issue, upstream, m = fixture()
                modify(e, issue, upstream, m)
                with self.assertRaises(ValueError):
                    plan(e, issue, upstream, [], m)

    def test_duplicate_prs_fail_closed(self):
        e, issue, upstream, m = fixture()
        pr = {
            "id": 91,
            "number": 21,
            "state": "open",
            "user": {"login": "github-actions[bot]"},
            "base": {"ref": "main", "repo": {"id": 1345506543}},
            "head": {"ref": "source-selection/issue-42-ghostty", "repo": {"id": 1345506543}},
            "body": "<!-- t4t3z0r:source-selection:v1 issue=42 package=ghostty candidate=v1.4.1 -->\nReview issue: #42",
        }
        other = dict(pr, id=92, number=22)
        with self.assertRaises(ValueError):
            plan(e, issue, upstream, [pr, other], m)

    def test_paginated_pr_history(self):
        calls = []
        def api(endpoint):
            calls.append(endpoint)
            return [] if "page=2" in endpoint else [
                {"id": n} for n in range(1, 101)
            ]
        items = pull_history(api)
        self.assertEqual(len(items), 100)
        self.assertEqual(len(calls), 2)

    def test_workflow_stays_read_only(self):
        workflow = (
            ROOT / ".github/workflows"
            / "review-package-candidate-approval.yml"
        ).read_text()
        evaluate = workflow.split("\n  create-selection-pr:", 1)[0]
        self.assertIn("issues: read", workflow)
        self.assertIn("pull-requests: read", workflow)
        self.assertIn("contents: read", workflow)
        self.assertIn("GITHUB_RUN_ATTEMPT", workflow)
        self.assertNotIn("contents: write", evaluate)
        self.assertNotIn("gh pr create", evaluate)
        pre_dispatch, dispatcher = workflow.split(
            "\n  dispatch-selection-ci:", 1
        )
        self.assertNotIn("gh workflow run", pre_dispatch)
        self.assertNotIn("actions: write", pre_dispatch)
        self.assertIn("actions: write", dispatcher)
        self.assertNotIn("contents: write", dispatcher)
        self.assertNotIn("pull-requests: write", dispatcher)


if __name__ == "__main__":
    unittest.main()
