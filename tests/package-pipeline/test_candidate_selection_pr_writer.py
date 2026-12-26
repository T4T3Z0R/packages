import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from candidate_selection_pr_writer import render, verify_noctalia_manifest_delta
from verify_validation_source import next_noctalia_sequence, noctalia_version

MANIFEST = json.loads(
    (ROOT / "arch/packages/manifest.json").read_text()
)
ORIGINAL = json.dumps(MANIFEST, indent=2) + "\n"


def fixture(package, candidate):
    selected = MANIFEST["packages"][package]["source_ref"]
    number = 42
    config = MANIFEST["packages"][package]
    version_metadata = ({"version_base": config["version_base"],
                         "version_base_commit": config["version_base_commit"],
                         "version_sequence": next_noctalia_sequence(config)}
                        if package == "noctalia-custom" else {})
    return {
        **version_metadata,
        "status": "template_pr_ready",
        "package": package,
        "selected": selected,
        "candidate": candidate,
        "issue_number": number,
        "branch": f"source-selection/issue-{number}-{package}",
        "pr_marker": (
            f"<!-- t4t3z0r:source-selection:v1 issue={number}"
            f" package={package} candidate={candidate} -->"
        ),
        "pr_title": f"Select {package} candidate {candidate}",
        "pr_created": False,
        "validation_dispatched": False,
        "publication_authorized": False,
    }


class SourceSelectionWriterTests(unittest.TestCase):
    def test_three_generated_recipe_packages(self):
        candidates = {
            "gameshell": "b" * 40,
            "noctalia-custom": "c" * 40,
            "noctalia-greeter-t4t3z0r": "v9.9.9",
        }

        for package, candidate in candidates.items():
            with self.subTest(package=package):
                plan = fixture(package, candidate)
                if package == "noctalia-greeter-t4t3z0r":
                    plan.update(source_tag_object="7" * 40, source_commit="8" * 40)
                updated, body = render(ORIGINAL, plan, compare=lambda old, new: -1)

                expected = copy.deepcopy(MANIFEST)
                expected["packages"][package]["source_ref"] = candidate

                if package == "noctalia-greeter-t4t3z0r":
                    expected["packages"][package].update(source_tag_object="7" * 40, source_commit="8" * 40)
                    self.assertIn("7" * 40, body)
                    self.assertIn("8" * 40, body)
                    with self.assertRaises(ValueError):
                        render(ORIGINAL, plan | {"source_tag_object": None})
                if package == "noctalia-custom":
                    expected["packages"][package]["version_sequence"] = plan["version_sequence"]
                    self.assertIn(noctalia_version(expected["packages"][package]), body)
                self.assertEqual(json.loads(updated), expected)
                self.assertIn(plan["pr_marker"], body)
                self.assertIn("After human review, use **Create a merge commit**", body)
                self.assertIn("No signing or publication", body)

    def test_noctalia_render_requires_metadata_and_monotonic_native_comparison(self):
        plan = fixture("noctalia-custom", "0" * 40)
        higher = str(int(plan["version_base"].split(".")[0]) + 1) + ".0.0"
        plan.update(version_base=higher, version_base_commit="e" * 40)
        updated, _ = render(ORIGINAL, plan, compare=lambda old, new: -1)
        self.assertEqual(json.loads(updated)["packages"]["noctalia-custom"]["version_base"], higher)
        for mutation in ({"version_sequence": None}, {"version_sequence": plan["version_sequence"] + 1},
                         {"version_base": "0.0.0"}, {"version_base_commit": None}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                render(ORIGINAL, plan | mutation, compare=lambda old, new: -1)
        with self.assertRaisesRegex(ValueError, "does not increase"):
            render(ORIGINAL, plan, compare=lambda old, new: 0)


    def test_noctalia_first_sequence_and_upstream_upgrade_guard(self):
        original = copy.deepcopy(MANIFEST)
        config = original["packages"]["noctalia-custom"]
        config.pop("version_sequence", None)
        before = json.dumps(original, indent=2) + "\n"

        plan = fixture("noctalia-custom", "e" * 40)
        higher = str(int(config["version_base"].split(".")[0]) + 1) + ".0.0"
        plan.update(
            version_base=higher,
            version_base_commit="d" * 40,
            version_sequence=next_noctalia_sequence(config),
        )

        updated, _ = render(before, plan, compare=lambda a, b: -1)
        verify_noctalia_manifest_delta(before, updated, plan)

        mutations = (
            ("noctalia-custom", "auto_publish", True),
            ("noctalia-custom", "version_sequence", plan["version_sequence"] + 1),
            ("noctalia-custom", "version_base_commit", "f" * 40),
            ("noctalia-custom", "source_ref", "a" * 40),
            ("noctalia-custom", "unexpected_field", True),
            ("ghostty", "source_ref", "v99.0.0"),
        )

        for package, field, value in mutations:
            with self.subTest(package=package, field=field):
                altered = json.loads(updated)
                altered["packages"][package][field] = value
                with self.assertRaises(ValueError):
                    verify_noctalia_manifest_delta(
                        before, json.dumps(altered, indent=2) + "\n", plan
                    )

        with self.assertRaises(ValueError):
            verify_noctalia_manifest_delta(
                before, json.dumps(json.loads(updated)), plan
            )

        # Future selections with an existing sequence must also work.
        subsequent = dict(plan)
        subsequent.update(
            selected=plan["candidate"],
            candidate="a" * 40,
            version_sequence=plan["version_sequence"] + 1,
            pr_marker=plan["pr_marker"].replace("e" * 40, "a" * 40),
            pr_title=plan["pr_title"].replace("e" * 40, "a" * 40),
        )
        next_manifest, _ = render(
            updated, subsequent, compare=lambda a, b: -1
        )
        verify_noctalia_manifest_delta(updated, next_manifest, subsequent)

    def test_fixed_recipe_packages_rejected(self):
        for package in ("ghostty", "keepassxc", "syncthing", "wezterm"):
            with self.subTest(package=package):
                plan = fixture(package, "d" * 40)
                with self.assertRaises(ValueError):
                    render(ORIGINAL, plan)

    def test_all_fixed_recipe_packages(self):
        candidates = {
            "ghostty": "v9.9.9",
            "keepassxc": "9.9.9",
            "syncthing": "v9.9.9",
            "moonlight-qt": "v9.9.9",
            "wezterm": "d" * 40,
        }

        for package, candidate in candidates.items():
            with self.subTest(package=package):
                plan = fixture(package, candidate)
                plan["status"] = "fixed_pr_ready"

                config = MANIFEST["packages"][package]
                if (
                    package == "ghostty"
                    and config["source_ref"] == "v1.4.0"
                ):
                    original = (
                        Path(__file__).with_name("fixtures")
                        / "ghostty-m17/PKGBUILD.unpatched"
                    ).read_text()
                else:
                    original = (
                        ROOT / config["recipe"]
                    ).read_text()

                metadata = {
                    "package": package,
                    "candidate": candidate,
                    "pkgver": candidate.removeprefix("v"),
                }

                if package == "wezterm":
                    metadata["pkgver"] = (
                        "20240203.110809.5046fc22"
                        ".r999.gddddddddd"
                    )
                elif package == "moonlight-qt":
                    metadata["sha512"] = "a" * 128
                else:
                    metadata["sha256"] = "a" * 64

                updated, body, recipe = render(
                    ORIGINAL, plan,
                    recipe_source=original,
                    metadata=metadata,
                    compare=lambda old, new: -1,
                )

                expected = copy.deepcopy(MANIFEST)
                expected["packages"][package][
                    "source_ref"
                ] = candidate

                self.assertEqual(
                    json.loads(updated), expected
                )
                self.assertNotEqual(recipe, original)
                self.assertIn(
                    "pkgver=" + metadata["pkgver"],
                    recipe,
                )
                self.assertIn(plan["pr_marker"], body)
                self.assertIn(
                    "After human review, use **Create a merge commit**", body
                )
                self.assertIn(
                    "No signing or publication", body
                )

    def test_ghostty_backport_writer_blocks_transition(self):
        manifest = copy.deepcopy(MANIFEST)
        manifest["packages"]["ghostty"]["source_ref"] = "v1.4.0"

        candidate = "v9.9.9"
        plan = fixture("ghostty", candidate)
        plan["selected"] = "v1.4.0"
        plan["status"] = "fixed_pr_ready"

        recipe = (
            Path(__file__).with_name("fixtures")
            / "ghostty-m17/PKGBUILD.patched"
        ).read_text()

        metadata = {
            "package": "ghostty",
            "candidate": candidate,
            "pkgver": "9.9.9",
            "sha256": "a" * 64,
        }

        with self.assertRaisesRegex(
            ValueError, "backport retirement"
        ):
            render(
                json.dumps(manifest, indent=2) + "\n",
                plan,
                recipe_source=recipe,
                metadata=metadata,
                compare=lambda old, new: -1,
            )

    def test_fixed_selection_requires_metadata(self):
        plan = fixture("wezterm", "d" * 40)
        plan["status"] = "fixed_pr_ready"

        with self.assertRaisesRegex(
            ValueError, "requires source and metadata"
        ):
            render(ORIGINAL, plan)

    def test_generated_selection_rejects_metadata(self):
        plan = fixture("gameshell", "d" * 40)

        with self.assertRaisesRegex(
            ValueError, "Unexpected generated-recipe"
        ):
            render(
                ORIGINAL, plan,
                recipe_source="unexpected",
                metadata={},
            )

    def test_generated_selection_rejects_fixed_status(self):
        plan = fixture("gameshell", "d" * 40)
        plan["status"] = "fixed_pr_ready"

        with self.assertRaisesRegex(
            ValueError, "status mismatch"
        ):
            render(ORIGINAL, plan)

    def test_stale_manifest_rejected(self):
        plan = fixture("gameshell", "e" * 40)
        plan["selected"] = "f" * 40
        with self.assertRaises(ValueError):
            render(ORIGINAL, plan)

    def test_unapproved_manifest_rejected(self):
        altered = copy.deepcopy(MANIFEST)
        altered["packages"]["gameshell"]["status"] = "candidate"
        plan = fixture("gameshell", "e" * 40)

        with self.assertRaises(ValueError):
            render(json.dumps(altered, indent=2) + "\n", plan)

    def test_malformed_or_untrusted_plan_rejected(self):
        cases = (
            lambda p: p.update(status="existing_selection_pr"),
            lambda p: p.update(pr_created=True),
            lambda p: p.update(validation_dispatched=True),
            lambda p: p.update(publication_authorized=True),
            lambda p: p.update(issue_number=0),
            lambda p: p.update(branch="some-other-branch"),
            lambda p: p.update(pr_marker="incorrect"),
            lambda p: p.update(pr_title="incorrect"),
            lambda p: p.update(candidate="not-a-commit"),
        )
        for i, change in enumerate(cases):
            with self.subTest(case=i):
                plan = fixture("gameshell", "e" * 40)
                change(plan)
                with self.assertRaises(ValueError):
                    render(ORIGINAL, plan)

    def test_fixed_workflow_resolves_metadata_without_credentials(self):
        source = (
            ROOT / ".github/workflows"
            / "review-package-candidate-approval.yml"
        ).read_text()

        self.assertIn(
            "runuser -u selection-builder", source
        )
        self.assertIn("env -i", source)
        self.assertIn("fixed_recipe_metadata.py", source)
        self.assertIn(
            '--metadata "$scratch/metadata.json"', source
        )
        self.assertIn('--recipe "$recipe"', source)
        self.assertIn(
            'verify_source_contract.py', source
        )

    def test_workflow_checks_exact_changed_files(self):
        source = (
            ROOT / ".github/workflows"
            / "review-package-candidate-approval.yml"
        ).read_text()

        self.assertIn(
            'paths=(arch/packages/manifest.json)',
            source,
        )
        self.assertIn('paths+=("$recipe")', source)
        self.assertIn('git add -- "${paths[@]}"', source)
        self.assertIn(
            'git diff --cached --name-only', source
        )
        self.assertIn(
            'git diff --numstat -- arch/packages/manifest.json',
            source,
        )

    def test_writer_installs_required_comparison_tools(self):
        source = (
            ROOT / ".github/workflows"
            / "review-package-candidate-approval.yml"
        ).read_text()

        writer = source.split(
            "  create-selection-pr:", 1
        )[1]

        install = writer.split(
            "      - name: Install selection dependencies", 1
        )[1].split("      - name:", 1)[0]

        self.assertRegex(
            install,
            r"pacman -Syu[^\n]*\bdiffutils\b",
        )

        self.assertIn("vercmp diff cmp sort", install)

    def test_writer_permissions_are_isolated(self):
        source = (
            ROOT / ".github/workflows"
            / "review-package-candidate-approval.yml"
        ).read_text()

        evaluate, remaining = source.split(
            "\n  create-selection-pr:", 1
        )
        writer, dispatcher = remaining.split(
            "\n  dispatch-selection-ci:", 1
        )
        self.assertNotIn("actions: write", evaluate)
        self.assertNotIn("actions: write", writer)
        self.assertIn("actions: write", dispatcher)
        self.assertNotIn("contents: write", evaluate)
        self.assertNotIn("pull-requests: write", evaluate)
        self.assertIn("contents: write", writer)
        self.assertIn("pull-requests: write", writer)
        self.assertIn(
            "needs.evaluate.outputs.status == 'template_pr_ready'",
            writer,
        )
        self.assertIn(
            "needs.evaluate.outputs.status == 'fixed_pr_ready'",
            writer,
        )
        self.assertIn("--draft", writer)
        self.assertIn("GITHUB_RUN_ATTEMPT", writer)
        self.assertNotIn("gh workflow run", writer)
        self.assertNotIn("publish=true", writer)


if __name__ == "__main__":
    unittest.main()
