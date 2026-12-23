import base64
import copy
import json
import shutil
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from candidate_selection_handoff import live_plan, plan, pull_history
from publisher_pool import vercmp
from validation_inputs import manifest_inputs
from verify_validation_source import (
    FIRST_SEQUENCE, MAX_SEQUENCE, next_noctalia_sequence, noctalia_source_metadata,
    noctalia_version, validate_metadata, validate_noctalia_transition,
)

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

    def test_other_generated_recipes_are_eligible(self):
        for package, selected, candidate in (
            ("gameshell", "a" * 40, "b" * 40),
        ):
            with self.subTest(package=package):
                e, issue, upstream, m = fixture(
                    package, selected, candidate
                )
                result = plan(e, issue, upstream, [], m)
                self.assertEqual(result["status"], "template_pr_ready")
                self.assertFalse(result["pr_created"])

    def test_noctalia_handoff_resolves_new_upstream_base(self):
        package, old, source, base = "noctalia-custom", "c" * 40, "a" * 40, "b" * 40
        event, issue, upstream, manifest = fixture(package, old, source)
        manifest["packages"][package].update(
            upstream="T4T3Z0R/noctalia", version_base="5.6.0", version_base_commit="d" * 40
        )
        fork = "https://api.github.com/repos/T4T3Z0R/noctalia"
        official = "https://api.github.com/repos/noctalia-dev/noctalia"
        version = {"path": "VERSION", "type": "file", "encoding": "base64",
                   "content": base64.b64encode(b"5.7.0").decode()}
        routes = {
            f"{fork}/contents/VERSION?ref={source}": version,
            f"{official}/git/ref/tags/v5.7.0": {"ref": "refs/tags/v5.7.0", "object": {"type": "commit", "sha": base}},
            f"{official}/contents/VERSION?ref={base}": version,
            f"{fork}/compare/{base}...{source}?per_page=1": {"status": "ahead", "base_commit": {"sha": base}, "merge_base_commit": {"sha": base}},
        }
        result = plan(event, issue, upstream, [], manifest, fetch=routes.__getitem__)
        self.assertEqual(result["status"], "template_pr_ready")
        self.assertEqual((result["version_base"], result["version_base_commit"], result["version_sequence"]),
                         ("5.7.0", base, 100_000_000))
        self.assertFalse(result["publication_authorized"])
        routes[f"{fork}/compare/{base}...{source}?per_page=1"]["status"] = "diverged"
        with self.assertRaisesRegex(ValueError, "does not descend"):
            plan(event, issue, upstream, [], manifest, fetch=routes.__getitem__)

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

    def test_live_handoff_discovers_only_authorized_family(self):
        from report_upstream import report

        old, new = "a" * 40, "b" * 40
        event, issue, _, manifest = fixture("wezterm", old, new)
        manifest["packages"]["wezterm"].update(
            upstream="example/project", release_policy="development-commit")
        manifest["packages"]["broot"] = {
            "status": "approved", "auto_publish": False,
            "source_ref": "v1.0.0", "upstream": "other/project",
            "release_policy": "stable-tag",
        }
        calls = []

        def api(endpoint):
            calls.append(endpoint)
            if endpoint == "repos/T4T3Z0R/packages/issues/42":
                return issue
            self.assertIn("/pulls?state=all", endpoint)
            return []

        def fetch(url):
            calls.append(url)
            self.assertIn("/example/project", url)
            return {"default_branch": "main"} if url.endswith("/example/project") else {"sha": new}

        def discovery(registry, *, package):
            self.assertEqual(package, "wezterm")
            return report(registry, package=package, fetch=fetch,
                          ancestry_check=lambda repo, a, b: (repo, a, b) == ("example/project", old, new))

        result = live_plan(event, manifest, api=api, discovery=discovery)
        self.assertEqual(result["status"], "fixed_pr_ready")
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0], "repos/T4T3Z0R/packages/issues/42")
        self.assertIn("/pulls?state=all", calls[-1])

    def test_live_changed_or_unauthorized_approval_never_discovers_or_reads_prs(self):
        for change in ("body", "sender", "labels", "status"):
            with self.subTest(change=change):
                event, issue, _, manifest = fixture()
                if change == "body":
                    issue["body"] += "\nChanged"
                elif change == "sender":
                    event["sender"]["login"] = "other"
                elif change == "labels":
                    issue["labels"] = []
                else:
                    manifest["packages"]["ghostty"]["status"] = "candidate"

                def api(endpoint):
                    self.assertEqual(endpoint, "repos/T4T3Z0R/packages/issues/42")
                    return issue

                with self.assertRaises(ValueError):
                    live_plan(event, manifest, api=api, discovery=lambda *a, **k: self.fail("discovery"))

    def test_live_already_selected_requires_no_further_reads(self):
        event, issue, _, manifest = fixture()
        manifest["packages"]["ghostty"]["source_ref"] = "v1.4.1"

        def api(endpoint):
            self.assertEqual(endpoint, "repos/T4T3Z0R/packages/issues/42")
            return issue

        result = live_plan(event, manifest, api=api, discovery=lambda *a, **k: self.fail("discovery"))
        self.assertEqual(result["status"], "already_selected")
        self.assertFalse(result["publication_authorized"])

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


PACKAGE = "noctalia-custom"
CURRENT = {"status": "approved", "auto_publish": False,
           "recipe": "arch/noctalia-custom/PKGBUILD.in", "release_policy": "reviewed-commit",
           "source_ref": "23080f658aa845feeda54cf72cb842700c8bad8e",
           "version_base": "5.6.0",
           "version_base_commit": "a5444b9a2c2bc7c1aed5c59298a268e45de14055"}
FORK = "https://api.github.com/repos/T4T3Z0R/noctalia"
UPSTREAM = "https://api.github.com/repos/noctalia-dev/noctalia"
SOURCE, BASE, TAG = "0" * 40, "b" * 40, "d" * 40


def metadata_routes():
    version = {"path": "VERSION", "type": "file", "encoding": "base64",
               "content": base64.b64encode(b"5.7.0\n").decode()}
    return {
        f"{FORK}/contents/VERSION?ref={SOURCE}": copy.deepcopy(version),
        f"{UPSTREAM}/git/ref/tags/v5.7.0": {"ref": "refs/tags/v5.7.0", "object": {"type": "tag", "sha": TAG}},
        f"{UPSTREAM}/git/tags/{TAG}": {"sha": TAG, "tag": "v5.7.0", "object": {"type": "commit", "sha": BASE}},
        f"{UPSTREAM}/contents/VERSION?ref={BASE}": copy.deepcopy(version),
        f"{FORK}/compare/{BASE}...{SOURCE}?per_page=1": {"status": "ahead", "base_commit": {"sha": BASE}, "merge_base_commit": {"sha": BASE}},
    }


class NoctaliaVersionTests(unittest.TestCase):
    def test_exact_annotated_upstream_base(self):
        self.assertEqual(noctalia_source_metadata(SOURCE, metadata_routes().__getitem__),
                         {"version_base": "5.7.0", "version_base_commit": BASE})

    def test_invalid_source_metadata_fails_closed(self):
        mutations = [
            (f"{FORK}/contents/VERSION?ref={SOURCE}", {"type": "symlink"}),
            (f"{FORK}/contents/VERSION?ref={SOURCE}", {"content": "!!!"}),
            (f"{FORK}/contents/VERSION?ref={SOURCE}", {"content": base64.b64encode(b"05.7.0").decode()}),
            (f"{UPSTREAM}/git/ref/tags/v5.7.0", {"ref": "refs/heads/v5.7.0"}),
            (f"{UPSTREAM}/git/tags/{TAG}", {"tag": "v5.7.1"}),
            (f"{UPSTREAM}/git/tags/{TAG}", {"object": {"type": "tree", "sha": BASE}}),
            (f"{UPSTREAM}/contents/VERSION?ref={BASE}", {"content": base64.b64encode(b"5.6.0").decode()}),
            (f"{FORK}/compare/{BASE}...{SOURCE}?per_page=1", {"merge_base_commit": {"sha": TAG}}),
            (f"{FORK}/compare/{BASE}...{SOURCE}?per_page=1", {"status": "behind"}),
        ]
        for endpoint, mutation in mutations:
            with self.subTest(endpoint=endpoint, mutation=mutation):
                routes = metadata_routes()
                routes[endpoint].update(mutation)
                with self.assertRaises(ValueError):
                    noctalia_source_metadata(SOURCE, routes.__getitem__)

    def test_sequence_validation_and_fingerprint_identity(self):
        self.assertNotIn("version_sequence", manifest_inputs(PACKAGE, CURRENT))
        self.assertEqual(next_noctalia_sequence(CURRENT), FIRST_SEQUENCE)
        new = dict(CURRENT, source_ref=SOURCE, version_sequence=FIRST_SEQUENCE)
        validate_noctalia_transition(CURRENT, new)
        self.assertEqual(manifest_inputs(PACKAGE, new)["version_sequence"], FIRST_SEQUENCE)
        self.assertNotEqual(manifest_inputs(PACKAGE, new), manifest_inputs(PACKAGE, dict(new, version_sequence=FIRST_SEQUENCE+1)))
        for invalid in (True, "100000000", None, FIRST_SEQUENCE-1, MAX_SEQUENCE+1):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "invalid version_sequence"):
                validate_metadata(PACKAGE, dict(new, version_sequence=invalid))
        with self.assertRaisesRegex(ValueError, "exhausted"):
            next_noctalia_sequence(dict(new, version_sequence=MAX_SEQUENCE))

    @unittest.skipUnless(shutil.which("vercmp"), "requires native Arch vercmp")
    def test_native_ordering_preserves_current_identity_and_advances(self):
        previous = noctalia_version(CURRENT) + "-2"
        self.assertEqual(previous, "5.6.0.custom.23080f65-2")
        first = dict(CURRENT, source_ref="f" * 40, version_sequence=FIRST_SEQUENCE)
        second = dict(first, source_ref="0" * 40, version_sequence=FIRST_SEQUENCE+1)
        third = dict(second, source_ref="1" * 40, version_base="5.7.0",
                     version_base_commit=BASE, version_sequence=FIRST_SEQUENCE+2)
        for old, new in ((CURRENT, first), (first, second), (second, third)):
            validate_noctalia_transition(old, new)
            self.assertEqual(vercmp(noctalia_version(old)+"-2", noctalia_version(new)+"-2"), -1)
        for legacy_hash in ("99999999", "ffffffff", "0a0dd757", "23080f65"):
            with self.subTest(legacy_hash=legacy_hash):
                self.assertEqual(vercmp("5.6.0.custom."+legacy_hash+"-99", noctalia_version(first)+"-2"), -1)


if __name__ == "__main__":
    unittest.main()
