import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from package_release_contract import (
    CONTRACTS, SUPPORTED, TEMPLATE_PACKAGES,
    VALIDATION_JOBS, workflow_file,
)


class ReleaseContractTests(unittest.TestCase):
    def test_registry_matches_approved_manifest(self):
        manifest = json.loads(
            (ROOT / "arch/packages/manifest.json").read_text()
        )
        approved = {
            name for name, config in manifest["packages"].items()
            if config["status"] == "approved"
        }
        self.assertEqual(approved, set(SUPPORTED))
        self.assertEqual(approved, set(CONTRACTS))
        self.assertEqual(approved, set(VALIDATION_JOBS))

    def test_registry_matches_workflows_and_recipes(self):
        manifest = json.loads(
            (ROOT / "arch/packages/manifest.json").read_text()
        )
        for name, spec in CONTRACTS.items():
            with self.subTest(package=name):
                self.assertEqual(workflow_file(name), spec.workflow)
                workflow = (
                    ROOT / ".github/workflows" / spec.workflow
                ).read_text()
                self.assertIn(
                    f"name: {spec.validation_job}", workflow
                )
                self.assertIn(
                    f"PACKAGE_NAME: {name}", workflow
                )
                self.assertIn(
                    "name: arch-repo-publish", workflow
                )
                suffix = (
                    "PKGBUILD.in"
                    if name in TEMPLATE_PACKAGES
                    else "PKGBUILD"
                )
                self.assertEqual(
                    manifest["packages"][name]["recipe"],
                    f"arch/{name}/{suffix}",
                )

    def test_unknown_package_rejected(self):
        with self.assertRaises(ValueError):
            workflow_file("unregistered-package")

    def test_family_membership_matches_assembly_workflows_and_retention(self):
        assembly = (ROOT / "scripts/package-pipeline/assemble-repository.sh").read_text()
        cases = assembly.split('case "$PACKAGE_NAME" in', 1)[1].split("esac", 1)[0]
        blocks = dict(re.findall(r"^  ([a-z-]+)\)\n(.*?)^    ;;", cases, re.MULTILINE | re.DOTALL))
        required = []
        optional = []
        for name, spec in CONTRACTS.items():
            with self.subTest(family=name):
                block = blocks.get(name, "")
                for kind, identities in (("required", spec.required[1:]), ("optional", spec.optional)):
                    match = re.search(rf"{kind}_companions=\(([^)]*)\)", block)
                    self.assertEqual(set(identities), set(match[1].split()) if match else set())
                self.assertEqual(spec.required[0], name)
                workflow = (ROOT / ".github/workflows" / spec.workflow).read_text()
                for identity in spec.required[1:] + spec.optional:
                    self.assertIn(identity, workflow)
                if name.startswith("noctalia-"):
                    recipe = (ROOT / "arch" / name / "PKGBUILD.in").read_text()
                    self.assertIn(f"arch=('{spec.architecture}')", recipe)
                else:
                    self.assertIn(f"-{spec.architecture}.pkg.tar.zst", workflow)
                required.extend(spec.required)
                optional.extend(spec.optional)
        retention = json.loads((ROOT / "arch/packages/retention.json").read_text())
        self.assertEqual((len(CONTRACTS), len(required), len(optional)), (13, 19, 11))
        self.assertEqual(len(set(required + optional)), 30)
        self.assertEqual(set(required + optional), retention["previous_versions"].keys())


if __name__ == "__main__":
    unittest.main()
