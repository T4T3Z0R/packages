import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from candidate_selection_pr_writer import render
from dispatch_unsigned_validation import request
from merged_selection_validation import changed_source, collection, plan, require_selection_merge
from test_candidate_selection_pr_writer import ORIGINAL, fixture as draft_fixture
from verify_validation_source import SOURCE_METADATA

BEFORE = "a" * 40
AFTER = "b" * 40
WHEN = "2026-11-23T13:00:00Z"


def fixture(package="noctalia-custom", old="c" * 40, new="d" * 40):
    old_config = {"status": "approved", "auto_publish": False,
                  "source_ref": old, "release_policy": "reviewed-commit"}
    if package in ("gameshell", "noctalia-custom"):
        old_config.update(version_base="1.2.3", version_base_commit="a" * 40)
    if package == "gameshell":
        old_config.update(release_policy="development-commit",
                          tracking_ref="refs/tags/latest")
    elif package == "noctalia-greeter-t4t3z0r":
        old_config.update(release_policy="stable-git-tag",
                          source_tag_object="4" * 40, source_commit="5" * 40)
    elif package in ("ghostty", "keepassxc", "syncthing", "moonlight-qt"):
        old_config["release_policy"] = "stable-tag"
    elif package == "wezterm":
        old_config["release_policy"] = "development-commit"
    old_manifest = {"schema_version": 1, "packages": {package: old_config}}
    new_manifest = copy.deepcopy(old_manifest)
    new_manifest["packages"][package]["source_ref"] = new
    if package == "noctalia-custom":
        new_manifest["packages"][package]["version_sequence"] = 100_000_000
    if package == "noctalia-greeter-t4t3z0r":
        new_manifest["packages"][package].update(source_tag_object="6" * 40, source_commit="7" * 40)

    issue_number = 42
    marker = (f"<!-- t4t3z0r:source-selection:v1 issue={issue_number} "
              f"package={package} candidate={new} -->")
    review_line = f"Review issue: #{issue_number}"
    is_template = package in ("gameshell", "noctalia-custom",
                              "noctalia-greeter-t4t3z0r")
    branch = (f"source-selection/issue-{issue_number}-{package}"
              if is_template else "manual-source-selection")
    pr = {"id": 22, "number": 123, "merged_at": WHEN,
          "merged_by": {"login": "T4T3Z0R"}, "merge_commit_sha": AFTER,
          "base": {"ref": "main"}, "head": {"ref": branch},
          "body": f"{marker}\n{review_line}" if is_template else review_line}
    issue = {"number": issue_number, "state": "open",
             "title": f"Package candidate: {package} @ {new}",
             "user": {"login": "github-actions[bot]"},
             "labels": [{"name": "candidate:approved"}],
             "body": f"<!-- t4t3z0r:candidate-alert:v1 -->\n- Package: `{package}`\n- Selected: `{old}`\n"
                     f"- Candidate: `{new}`"}
    history = [{"id": 30, "event": "labeled", "created_at":
                "2026-11-23T12:00:00Z", "actor": {"login": "T4T3Z0R"},
                "label": {"name": "candidate:approved"}}]
    event = {"ref": "refs/heads/main", "before": BEFORE, "after": AFTER,
             "forced": False, "deleted": False,
             "repository": {"full_name": "T4T3Z0R/packages"},
             "sender": {"login": "T4T3Z0R"}}
    return [event, old_manifest, new_manifest, [pr], issue, history]


class MergedSelectionTests(unittest.TestCase):
    def test_legacy_selection_is_read_only_and_requires_absent_metadata_on_both_sides(self):
        for package, prior, candidate in (
            ("noctalia-custom", "c" * 40, "d" * 40),
            ("noctalia-greeter-t4t3z0r", "v1.7.0", "v1.7.1"),
            ("gameshell", "c" * 40, "d" * 40),
        ):
            with self.subTest(package=package):
                current = fixture(package, prior, candidate)
                legacy = copy.deepcopy(current)
                for tree in legacy[1:3]:
                    for field in SOURCE_METADATA[package]:
                        del tree["packages"][package][field]
                    tree["packages"][package].pop("version_sequence", None)

                with self.assertRaisesRegex(ValueError, "invalid"):
                    plan(*legacy)
                result = plan(*legacy, reconciling=True)
                self.assertEqual(result["decision"], "reconcile_selection")
                self.assertEqual(result["selected"], candidate)
                self.assertNotIn("inputs", result)
                self.assertFalse(result["publication_authorized"])
                paths = {"arch/packages/manifest.json"}
                with self.assertRaisesRegex(ValueError, "No authorized merged selection"):
                    request(result, current[2], paths, "needs_validation")
                approval = plan(*current)
                with self.assertRaisesRegex(ValueError, "invalid"):
                    request(approval, legacy[2], paths, "needs_validation")

                first, second = SOURCE_METADATA[package]
                for side in (1, 2):
                    valid = current[side]["packages"][package]
                    for metadata in ({first: valid[first]}, {first: None, second: valid[second]}):
                        incomplete = copy.deepcopy(legacy)
                        incomplete[side]["packages"][package].update(metadata)
                        with self.subTest(side=side, metadata=metadata), self.assertRaisesRegex(ValueError, "invalid"):
                            plan(*incomplete, reconciling=True)

                # A previously pinned selection cannot fall back when pins are removed.
                with self.assertRaisesRegex(ValueError, "invalid"):
                    plan(current[0], current[1], *legacy[2:], reconciling=True)

    def test_owner_draft_can_include_a_new_reviewed_version_base(self):
        for package in ("noctalia-custom", "gameshell"):
            with self.subTest(package=package):
                before = json.loads(ORIGINAL)
                previous = before["packages"][package]["source_ref"]
                candidate = "d" * 40
                draft, _ = render(ORIGINAL, draft_fixture(package, candidate), compare=lambda old, new: -1)
                args = fixture(package, previous, candidate)
                args[1:3] = [before, json.loads(draft)]
                args[2]["packages"][package].update(
                    version_base=str(int(before["packages"][package]["version_base"].split(".")[0])+1)+".0.0",
                    version_base_commit="e" * 40)
                approval = plan(*args)
                guarded = request(approval, args[2], {"arch/packages/manifest.json"}, "needs_validation")
                self.assertEqual(guarded["request"]["inputs"]["source_ref"], candidate)
                self.assertEqual(plan(*args, reconciling=True)["decision"], "reconcile_selection")

                args[2]["packages"][package]["version_base"] = "2.0.0\nPKGVER=invalid"
                with self.assertRaisesRegex(ValueError, "invalid version_base"):
                    plan(*args)
                with self.assertRaisesRegex(ValueError, "invalid version_base"):
                    request(approval, args[2], {"arch/packages/manifest.json"}, "needs_validation")

    def test_noctalia_merge_requires_next_sequence_and_no_backward_base(self):
        for mutation in ({"version_sequence": 100_000_001}, {"version_sequence": None},
                         {"version_base": "1.2.2"}, {"version_base_commit": "e" * 40}):
            args = fixture()
            args[2]["packages"]["noctalia-custom"].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                plan(*args)
        args = fixture()
        del args[2]["packages"]["noctalia-custom"]["version_sequence"]
        with self.assertRaisesRegex(ValueError, "version_sequence"):
            plan(*args)
        self.assertEqual(plan(*args, reconciling=True)["decision"], "reconcile_selection")
        args[1]["packages"]["noctalia-custom"]["version_sequence"] = 100_000_000
        with self.assertRaisesRegex(ValueError, "version_sequence"):
            plan(*args, reconciling=True)
        args[2]["packages"]["noctalia-custom"]["version_sequence"] = 100_000_001
        self.assertEqual(plan(*args)["decision"], "review_validation")
        after = copy.deepcopy(args[1])
        after["packages"]["noctalia-custom"]["version_sequence"] += 1
        with self.assertRaisesRegex(ValueError, "new source"):
            changed_source(args[1], after)

    def test_eight_packages_use_only_unsigned_dispatch_inputs(self):
        for package, old, new, expected_workflow, inputs in (
            ("gameshell", "c"*40, "d"*40, "publish-gameshell.yml",
             {"publish": False, "source_ref": "d" * 40}),
            ("noctalia-custom", "c"*40, "d"*40,
             "publish-noctalia-custom.yml", {"publish": False, "source_ref": "d"*40}),
            ("noctalia-greeter-t4t3z0r", "v1.7.1", "v1.7.2",
             "publish-noctalia-greeter.yml", {"publish": False, "source_tag": "v1.7.2"}),
            ("ghostty", "v1.4.0", "v1.4.1", "publish-ghostty.yml", {"publish": False}),
            ("keepassxc", "2.8.0", "2.8.1", "publish-keepassxc.yml", {"publish": False}),
            ("syncthing", "v2.1.7", "v2.1.8", "publish-syncthing.yml", {"publish": False}),
            ("wezterm", "c"*40, "d"*40, "publish-wezterm.yml", {"publish": False}),
            ("moonlight-qt", "v6.2.0", "v9.9.9", "publish-moonlight-qt.yml", {"publish": False}),
        ):
            with self.subTest(package=package):
                result = plan(*fixture(package, old, new))
                self.assertEqual(result["decision"], "review_validation")
                self.assertEqual(result["workflow"], expected_workflow)
                self.assertEqual(result["inputs"], inputs)
                self.assertFalse(result["validation_dispatched"])
                self.assertFalse(result["publication_authorized"])

    def test_initial_pins_do_not_request_dispatch_and_same_label_cannot_be_repointed(self):
        package = "noctalia-greeter-t4t3z0r"
        event, base, *_ = fixture(package, "v1.7.1", "v1.7.2")
        old = copy.deepcopy(base)
        for field in ("source_tag_object", "source_commit"):
            del old["packages"][package][field]
        self.assertEqual(plan(event, old, base, [])["decision"], "no_source_change")
        changed = copy.deepcopy(base)
        changed["packages"][package]["source_commit"] = "9" * 40
        with self.assertRaises(ValueError):
            plan(event, base, changed, [])

    def test_exact_bootstrap_does_not_dispatch(self):
        after = json.loads(
            (ROOT / "tests/package-pipeline/fixtures"
             / "bootstrap-seven-packages.json").read_text()
        )
        before = copy.deepcopy(after)
        for name in (
            "noctalia-custom",
            "noctalia-greeter-t4t3z0r",
            "gameshell",
        ):
            before["packages"].pop(name)

        event = fixture()[0]
        result = plan(event, before, after, [])

        self.assertEqual(
            result["decision"], "bootstrap_registry_expansion"
        )
        self.assertFalse(result["validation_dispatched"])
        self.assertFalse(result["publication_authorized"])

    def test_bootstrap_changes_fail_closed(self):
        after = json.loads(
            (ROOT / "tests/package-pipeline/fixtures"
             / "bootstrap-seven-packages.json").read_text()
        )
        before = copy.deepcopy(after)
        for name in (
            "noctalia-custom",
            "noctalia-greeter-t4t3z0r",
            "gameshell",
        ):
            before["packages"].pop(name)

        changes = (
            lambda m: m["packages"]["gameshell"].update(
                source_ref="f" * 40
            ),
            lambda m: m["packages"]["gameshell"].update(
                auto_publish=True
            ),
            lambda m: m["packages"]["ghostty"].update(
                source_ref="v0.0.0"
            ),
            lambda m: m["packages"].pop("noctalia-custom"),
            lambda m: m["packages"].update(
                unexpected={"status": "approved"}
            ),
        )

        for index, change in enumerate(changes):
            with self.subTest(case=index):
                modified = copy.deepcopy(after)
                change(modified)
                with self.assertRaises(ValueError):
                    changed_source(before, modified)

        incomplete = copy.deepcopy(before)
        incomplete["packages"].pop("wezterm")
        with self.assertRaises(ValueError):
            changed_source(incomplete, after)

    def test_moonlight_bootstrap_does_not_dispatch(self):
        after = json.loads(
            (ROOT / "tests/package-pipeline/fixtures"
             / "bootstrap-moonlight.json").read_text()
        )
        before = copy.deepcopy(after)
        before["packages"].pop("moonlight-qt")

        result = plan(fixture()[0], before, after, [])

        self.assertEqual(
            result["decision"], "bootstrap_registry_expansion"
        )
        self.assertFalse(result["validation_dispatched"])
        self.assertFalse(result["publication_authorized"])

    def test_moonlight_bootstrap_changes_fail_closed(self):
        after = json.loads(
            (ROOT / "tests/package-pipeline/fixtures"
             / "bootstrap-moonlight.json").read_text()
        )
        before = copy.deepcopy(after)
        before["packages"].pop("moonlight-qt")

        mutations = (
            lambda m: m["packages"]["moonlight-qt"].update(
                auto_publish=True
            ),
            lambda m: m["packages"]["moonlight-qt"].update(
                source_ref="v9.9.9"
            ),
            lambda m: m["packages"]["moonlight-qt"].update(
                upstream="other/moonlight-qt"
            ),
            lambda m: m["packages"]["ghostty"].update(
                source_ref="v9.9.9"
            ),
            lambda m: m["packages"].pop("wezterm"),
            lambda m: m["packages"].update(
                unexpected={"status": "approved"}
            ),
        )

        for mutate in mutations:
            modified = copy.deepcopy(after)
            mutate(modified)

            with self.assertRaises(ValueError):
                changed_source(before, modified)

    def test_no_source_change_is_noop(self):
        args = fixture()
        args[2] = copy.deepcopy(args[1])
        self.assertEqual(plan(*args)["decision"], "no_source_change")

    def test_multiple_changes_fail_closed(self):
        args = fixture()
        args[1]["packages"]["ghostty"] = {"status": "approved", "auto_publish": False,
                                            "source_ref": "v1.4.0"}
        args[2]["packages"]["ghostty"] = {"status": "approved", "auto_publish": False,
                                            "source_ref": "v1.4.1"}
        with self.assertRaisesRegex(ValueError, "Multiple"):
            plan(*args)

    def test_other_manifest_field_modification_rejected(self):
        args = fixture()
        args[2]["packages"]["noctalia-custom"]["auto_publish"] = True
        with self.assertRaises(ValueError):
            plan(*args)

    def test_invalid_event_and_untrusted_pr_rejected(self):
        for mutate in (
            lambda a: a[0]["sender"].update(login="stranger"),
            lambda a: a[0].update(ref="refs/heads/feature"),
            lambda a: a[0].update(forced=True),
            lambda a: a[3][0].update(merge_commit_sha="c"*40),
            lambda a: a[3][0]["merged_by"].update(login="stranger"),
            lambda a: a[3][0]["base"].update(ref="development"),
            lambda a: a[3][0].update(body="no review issue"),
            lambda a: a[3][0]["head"].update(ref="unexpected"),
        ):
            with self.subTest(mutate=repr(mutate)):
                args = fixture()
                mutate(args)
                with self.assertRaises(ValueError):
                    plan(*args)

    def test_untrusted_or_revoked_issue_rejected(self):
        for mutate in (
            lambda a: a[4].update(state="closed", labels=[]),
            lambda a: a[4]["user"].update(login="stranger"),
            lambda a: a[4]["labels"].append({"name":"candidate:denied"}),
            lambda a: a[4].update(title="wrong title"),
            lambda a: a[4].update(body="malformed"),
            lambda a: a[5][0]["actor"].update(login="stranger"),
            lambda a: a[5][0].update(event="unlabeled"),
            lambda a: a[5][0].update(created_at="2026-11-23T14:00:00Z"),
        ):
            with self.subTest(mutate=repr(mutate)):
                args = fixture()
                mutate(args)
                with self.assertRaises(ValueError):
                    plan(*args)

    def test_owner_unlabels_after_approval_is_rejected(self):
        args = fixture()
        args[5].append({"id": 31, "event": "unlabeled",
                        "label": {"name": "candidate:approved"},
                        "created_at": "2026-11-23T12:01:00Z",
                        "actor": {"login": "T4T3Z0R"}})
        with self.assertRaises(ValueError):
            plan(*args)

    def test_legacy_wezterm_approval_accepted(self):
        args = fixture("wezterm", "e1eae81a56be8b5487dc77a29616afa568fb57b7",
                       "ee6f3044d09f83f21a32aead8dac2bc2a32e7fcb")
        args[4].update(id=6550654489, number=16,
                       body=args[4]["body"].replace("<!-- t4t3z0r:candidate-alert:v1 -->\n", ""))
        args[3][0]["body"] = "Review issue: #16"
        self.assertEqual(plan(*args)["decision"], "review_validation")

    def test_pagination_and_duplicates(self):
        calls = []
        def api(endpoint):
            calls.append(endpoint)
            if "page=2" in endpoint:
                return []
            return [{"id": n} for n in range(1, 101)]
        self.assertEqual(len(collection(api, "repos/T4T3Z0R/packages/issues/1/events")), 100)
        self.assertEqual(len(calls), 2)
        with self.assertRaises(ValueError):
            collection(lambda url: [{"id": 1}, {"id": 1}], "x")

    def test_automated_selection_requires_two_exact_merge_parents(self):
        head = "c" * 40
        require_selection_merge([BEFORE, head], BEFORE, head=head)
        for parents in ([BEFORE], [head, BEFORE], [BEFORE, AFTER], [BEFORE, head, AFTER]):
            with self.subTest(parents=parents), self.assertRaisesRegex(ValueError, "Create a merge commit"):
                require_selection_merge(parents, BEFORE, head=head)

    def test_controller_is_read_only_for_push(self):
        s = (ROOT / ".github/workflows/package-validation-controller.yml").read_text()
        self.assertIn("branches: [main]", s)
        self.assertIn("github.event_name == 'workflow_dispatch'", s)
        self.assertIn("name: Verify merged source selection", s)
        self.assertIn("pull-requests: read", s)
        self.assertIn("issues: read", s)
        reader = s.split("\n  dispatch-release-approval:", 1)[0]
        self.assertNotIn("actions: write", reader)
        self.assertNotIn("contents: write", s)
        self.assertNotIn("gh workflow run", s)
        self.assertNotIn("--field publish=true", s)


if __name__ == "__main__":
    unittest.main()
