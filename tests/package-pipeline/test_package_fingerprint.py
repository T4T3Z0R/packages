import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from package_fingerprint import fingerprint
from select_package_validation import select_revisions
from validation_inputs import input_paths, manifest_inputs, MODEL_PATH


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

        self.git("init", "-q")
        self.git("config", "user.name", "Package Test")
        self.git(
            "config", "user.email", "test@example.invalid"
        )

        self.manifest_path = (
            self.root / "arch/packages/manifest.json"
        )
        self.recipe_path = (
            self.root / "arch/ghostty/PKGBUILD"
        )
        self.workflow_path = (
            self.root / ".github/workflows/publish-ghostty.yml"
        )
        self.pipeline_path = (
            self.root / "scripts/package-pipeline/release_approval_policy.py"
        )

        for path in (
            self.manifest_path,
            self.recipe_path,
            self.workflow_path,
            self.pipeline_path,
        ):
            path.parent.mkdir(parents=True, exist_ok=True)

        self.config = {
            "source_ref": "v1.4.0",
            "release_policy": "stable-tag",
            "recipe": "arch/ghostty/PKGBUILD",
            "status": "approved",
            "auto_publish": False,
        }
        self.write_manifest()
        self.recipe_path.write_text("pkgver=1.4.0\n")
        self.workflow_path.write_text("name: Ghostty\n")
        self.pipeline_path.write_text("POLICY = 1\n")

        self.legacy = self.commit("schema 2")
        for dependency in input_paths("ghostty")[2:]:
            (self.root / dependency).write_text(f"# {dependency}\n")
        self.base = self.commit("schema 3")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.root), *args],
            stderr=subprocess.PIPE,
        ).decode().strip()

    def write_manifest(self):
        self.manifest_path.write_text(json.dumps({
            "packages": {"ghostty": self.config}
        }))

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def test_unrelated_commit_preserves_fingerprint(self):
        before = fingerprint(
            self.root, self.base, "ghostty"
        )
        (self.root / "README.md").write_text("documentation\n")
        after_commit = self.commit("documentation")
        self.assertEqual(
            before,
            fingerprint(
                self.root, after_commit, "ghostty"
            ),
        )

    def test_source_selection_changes_fingerprint(self):
        before = fingerprint(
            self.root, self.base, "ghostty"
        )
        self.config["source_ref"] = "v1.4.1"
        self.write_manifest()
        revision = self.commit("new source")
        self.assertNotEqual(
            before, fingerprint(self.root, revision, "ghostty")
        )

    def test_recipe_changes_fingerprint(self):
        before = fingerprint(
            self.root, self.base, "ghostty"
        )
        self.recipe_path.write_text("pkgver=1.4.1\n")
        revision = self.commit("new recipe")
        self.assertNotEqual(
            before, fingerprint(self.root, revision, "ghostty")
        )

    def test_ghostty_local_patch_is_bound(self):
        patch = self.recipe_path.parent / "ghostty-clear-screen.patch"

        before = fingerprint(
            self.root, self.base, "ghostty"
        )

        patch.write_text("first patch\n")
        added = self.commit("add local patch")

        first = fingerprint(self.root, added, "ghostty")
        self.assertNotEqual(before, first)
        self.assertEqual(
            select_revisions(self.root, self.base, added),
            ["ghostty"],
        )

        patch.write_text("modified patch\n")
        changed = self.commit("modify local patch")

        self.assertNotEqual(
            first, fingerprint(self.root, changed, "ghostty")
        )
        self.assertEqual(
            select_revisions(self.root, added, changed),
            ["ghostty"],
        )

    def test_workflow_changes_fingerprint(self):
        before = fingerprint(
            self.root, self.base, "ghostty"
        )
        self.workflow_path.write_text(
            "name: Ghostty\n# changed\n"
        )
        revision = self.commit("workflow update")
        self.assertNotEqual(
            before, fingerprint(self.root, revision, "ghostty")
        )


    def test_shared_validation_change_selects_affected_package_and_changes_fingerprint(self):
        before = fingerprint(self.root, self.base, "ghostty")
        (self.root / "scripts/package-pipeline/xfce_source.py").write_text("# Updated imported policy\n")
        revision = self.commit("shared source policy")
        self.assertNotEqual(before, fingerprint(self.root, revision, "ghostty"))
        self.assertEqual(select_revisions(self.root, self.base, revision), ["ghostty"])

    def test_operator_scripts_and_composite_are_outside_unsigned_identity(self):
        before = fingerprint(self.root, self.base, "ghostty")
        self.pipeline_path.write_text("POLICY = 2\n")
        for name in ("candidate_notification_io.py", "pool_maintenance.py", "publication_orchestration.py"):
            self.pipeline_path.with_name(name).write_text("# Unrelated shared operation\n")
        composite = self.root / ".github/actions/publish-package/action.yml"
        composite.parent.mkdir(parents=True)
        composite.write_text("name: Protected publish\n")
        revision = self.commit("unrelated operations")
        self.assertEqual(before, fingerprint(self.root, revision, "ghostty"))
        self.assertEqual(select_revisions(self.root, self.base, revision), [])

    def test_manifest_fields_align_with_selection(self):
        before = fingerprint(self.root, self.base, "ghostty")
        self.config["license"] = "metadata only"
        self.write_manifest()
        metadata = self.commit("descriptive change")
        self.assertEqual(before, fingerprint(self.root, metadata, "ghostty"))
        self.assertEqual(select_revisions(self.root, self.base, metadata), [])

        self.config["upstream"] = "owner/repo"
        self.write_manifest()
        revision = self.commit("upstream identity change")
        self.assertNotEqual(before, fingerprint(self.root, revision, "ghostty"))
        self.assertEqual(select_revisions(self.root, metadata, revision), ["ghostty"])

    def test_missing_required_validation_input_fails_closed(self):
        (self.root / "scripts/package-pipeline/verify_source_contract.py").unlink()
        revision = self.commit("remove validator")
        with self.assertRaisesRegex(ValueError, "Missing unsigned validation input"):
            fingerprint(self.root, revision, "ghostty")

    def test_unrelated_test_change_preserves_fingerprint(self):
        before = fingerprint(self.root, self.base, "ghostty")

        path = self.root / "tests/package-pipeline/test_example.py"
        path.parent.mkdir(parents=True)
        path.write_text("# Test-only change\n")
        revision = self.commit("add unrelated test")

        self.assertEqual(
            before, fingerprint(self.root, revision, "ghostty")
        )

    def test_historical_fingerprint_preserves_schema_2(self):
        def oid(path):
            return self.git("rev-parse", f"{self.legacy}:{path}")

        old_inputs = {
            "schema": 2, "package": "ghostty", "manifest": self.config,
            "recipe_tree": oid("arch/ghostty"),
            "workflow_blob": oid(".github/workflows/publish-ghostty.yml"),
            "shared_pipeline_tree": oid("scripts/package-pipeline"),
        }
        old_bytes = json.dumps(old_inputs, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(fingerprint(self.root, self.legacy, "ghostty"), hashlib.sha256(old_bytes).hexdigest())
        self.assertNotEqual(fingerprint(self.root, self.legacy, "ghostty"), fingerprint(self.root, self.base, "ghostty"))
        self.assertEqual(select_revisions(self.root, self.legacy, self.base), ["ghostty"])

    def test_isolation_inputs_preserve_history_and_bind_exact_consumers(self):
        names = ("gameshell", "noctalia-custom", "noctalia-greeter-t4t3z0r")
        manifest = json.loads((ROOT / "arch/packages/manifest.json").read_text())
        configs = {name: manifest["packages"][name] for name in names}
        configs["ghostty"] = self.config
        self.manifest_path.write_text(json.dumps({"packages": configs}))
        for name in names:
            paths = input_paths(name, include_isolation=False)
            recipe = self.root / configs[name]["recipe"]
            recipe.parent.mkdir(parents=True, exist_ok=True)
            recipe.write_text("pkgrel=1\n")
            for relative in paths[1:]:
                path = self.root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"# historical {relative}\n")
        historical = self.commit("original generated schema 3")
        previous = {}
        for name in names:
            entries = self.git("ls-tree", historical, "--", *(
                path.rstrip("/") for path in input_paths(name, include_isolation=False)
            ))
            old = {"schema": 3, "package": name,
                   "manifest": manifest_inputs(name, configs[name]), "inputs": entries}
            expected = hashlib.sha256(json.dumps(old, sort_keys=True,
                                       separators=(",", ":")).encode()).hexdigest()
            previous[name] = expected
            self.assertEqual(fingerprint(self.root, historical, name), expected)
        (self.root / MODEL_PATH).write_bytes((ROOT / MODEL_PATH).read_bytes())
        for name in names:
            for relative in input_paths(name)[3:]:
                path = self.root / relative
                if not path.exists():
                    path.write_text(f"# {relative}\n")
        baseline = self.commit("isolation input model")
        for name in names:
            self.assertEqual(fingerprint(self.root, historical, name), previous[name])
            self.assertNotEqual(fingerprint(self.root, baseline, name), previous[name])
        for script, consumers in (
            ("validation_archive.py", set(names)),
            ("validate_noctalia_candidate.py", set(names)),
            ("validate_gameshell_candidate.py", {"gameshell"}),
            ("review_arch_image.py", {"gameshell"}),
        ):
            path = self.pipeline_path.with_name(script)
            path.write_text(path.read_text() + "# changed\n")
            revision = self.commit(script)
            affected = set(select_revisions(self.root, baseline, revision))
            self.assertEqual(affected, consumers)
            for name in configs:
                self.assertEqual(fingerprint(self.root, baseline, name) !=
                                 fingerprint(self.root, revision, name), name in consumers)
            baseline = revision
        self.pipeline_path.with_name("validation_archive.py").unlink()
        missing = self.commit("missing archive helper")
        for name in names:
            with self.assertRaisesRegex(ValueError, "Missing unsigned validation input"):
                fingerprint(self.root, missing, name)

    def test_native_parity_scopes_byte_checks_and_keeps_full_dispatch(self):
        manifest = json.loads((ROOT / "arch/packages/manifest.json").read_text())
        self.manifest_path.write_text(json.dumps(manifest))
        for name in ("validation_inputs.py", "verify_source_contract.py", "mate_source.py", "xfce_source.py"):
            relative = Path("scripts/package-pipeline") / name
            (self.root / relative).write_bytes((ROOT / relative).read_bytes())
        expected = set()
        for name, config in manifest["packages"].items():
            if not config["recipe"].endswith("/PKGBUILD"):
                continue
            path = self.root / config["recipe"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text((ROOT / config["recipe"]).read_text())
            expected.add(name)
        baseline = self.commit("complete fixed recipes")

        workflow_text = (ROOT / ".github/workflows/test-package-pipeline.yml").read_text()
        self.assertNotIn("\n  push:\n", workflow_text)
        self.assertNotIn('event_name == "push"', workflow_text)
        workflow = workflow_text.split(
            "      - name: Verify native fixed-recipe metadata parity", 1
        )[1]
        code = textwrap.dedent(workflow.split("<<'PYTHON'\n", 1)[1].split("          PYTHON\n", 1)[0])
        event = self.root / "event.json"
        env = os.environ | {"PYTHONPATH": str(ROOT / "scripts/package-pipeline"),
                            "GITHUB_EVENT_PATH": str(event)}

        def planned(event_name, revision, payload, ref):
            event.write_text(json.dumps(payload))
            env.update(GITHUB_EVENT_NAME=event_name, GITHUB_SHA=revision, GITHUB_REF=ref)
            subprocess.run(
                [sys.executable, "-c", code, str(self.root)], check=True, cwd=self.root, env=env,
            )
            return set(json.loads((self.root / "expected.json").read_text()))

        self.git("commit", "--allow-empty", "-qm", "unrelated implementation")
        current = self.git("rev-parse", "HEAD")
        self.assertEqual(planned("pull_request", current, {"pull_request": {"base": {"sha": baseline}}},
                                 "refs/pull/1/merge"), set())
        self.assertEqual(planned("workflow_dispatch", current, {}, "refs/heads/feature"), expected)

        ghostty_metadata = json.loads(
            (self.root / "expected.json").read_text()
        )["ghostty"]

        if manifest["packages"]["ghostty"]["source_ref"] == "v1.4.0":
            self.assertEqual(
                ghostty_metadata["checksum"],
                "2e2a2516f9bea89a4991ad7c9401b77682eed366387a5b1d7c629472b5d11a43",
            )

        thunar = self.root / manifest["packages"]["thunar"]["recipe"]
        thunar.write_text(thunar.read_text() + "\n# New committed recipe input\n")
        event.unlink()
        (self.root / "expected.json").unlink()
        changed = self.commit("select new Thunar input")
        self.assertEqual(planned("pull_request", changed, {"pull_request": {"base": {"sha": current}}},
                                 "refs/pull/1/merge"), {"thunar"})
        self.assertEqual(planned("workflow_dispatch", changed, {}, "refs/heads/source-selection/issue-1-thunar"),
                         {"thunar"})
        self.assertEqual(planned("pull_request", changed, {"pull_request": {"base": {"sha": "0" * 40}}},
                                 "refs/pull/1/merge"), expected)

    def test_unapproved_package_rejected(self):
        self.config["status"] = "candidate"
        self.write_manifest()
        revision = self.commit("revoke approval")
        with self.assertRaises(ValueError):
            fingerprint(self.root, revision, "ghostty")

    def test_auto_publication_rejected(self):
        self.config["auto_publish"] = True
        self.write_manifest()
        revision = self.commit("unsafe manifest")
        with self.assertRaises(ValueError):
            fingerprint(self.root, revision, "ghostty")

    def test_unrecognized_package_rejected(self):
        with self.assertRaises(ValueError):
            fingerprint(self.root, self.base, "unregistered-package")

    def test_missing_workflow_fails_closed(self):
        self.workflow_path.unlink()
        revision = self.commit("remove workflow")
        with self.assertRaises(ValueError):
            fingerprint(self.root, revision, "ghostty")


if __name__ == "__main__":
    unittest.main()
