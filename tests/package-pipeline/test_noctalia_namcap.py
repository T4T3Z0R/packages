import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts/package-pipeline/validate_noctalia_namcap.py"
spec = importlib.util.spec_from_file_location("validate_noctalia_namcap", MODULE_PATH)
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)

ALLOWED = (
    "noctalia-custom E: ELF file "
    "('usr/libexec/noctalia/noctalia-pam-helper') outside of a valid path."
)


class NoctaliaNamcapValidationTests(unittest.TestCase):
    def run_reports(self, reports):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for name, content in reports.items():
                path = Path(directory) / name
                path.write_text(content)
                paths.append(path)
            return validator.find_errors(paths)

    def test_exact_verified_helper_error_is_allowed(self):
        self.assertTrue(validator.is_allowed_diagnostic(ALLOWED))
        self.assertEqual(self.run_reports({"package.txt": ALLOWED + "\n"}), [])

    def test_altered_path_and_wording_are_not_allowed(self):
        for line in (
            ALLOWED.replace("noctalia-pam-helper", "other-helper"),
            ALLOWED.replace("outside of a valid path", "outside valid path"),
        ):
            with self.subTest(line=line):
                self.assertFalse(validator.is_allowed_diagnostic(line))
                self.assertEqual(len(self.run_reports({"package.txt": line + "\n"})), 1)

    def test_unrelated_fatal_namcap_error_is_rejected(self):
        report = ALLOWED + "\nnoctalia-custom E: Package contains a broken symlink.\n"
        errors = self.run_reports({"package.txt": report})
        self.assertEqual(len(errors), 1)
        self.assertIn(" E: Package contains a broken symlink.", errors[0])

    def test_missing_expected_report_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            errors = validator.find_errors([Path(directory) / "missing.txt"])
        self.assertEqual(len(errors), 1)
        self.assertIn("Missing expected namcap report", errors[0])

    def test_warning_is_nonfatal(self):
        self.assertEqual(self.run_reports({"package.txt": "noctalia-custom W: warning\n"}), [])

    def test_execution_status_and_diagnostics_are_handled_independently(self):
        cases = (
            ("", "0", False, 0),
            ("fixture W: warning", "0", False, 0),
            ("fixture E: package diagnostic", "0", False, 1),
            ("Error: Loading package failed", "0", False, 1),
            (ALLOWED, "0", True, 0),
            (ALLOWED, "0", False, 1),
            (ALLOWED, "1", True, 1),
            ("", "2", False, 1),
            ("", "signal", False, 1),
            ("", "missing", False, 1),
        )
        for output, status, allow_helper, expected in cases:
            with self.subTest(status=status, output=output, allow_helper=allow_helper), \
                    tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                tool = scratch / "namcap"
                if status != "missing":
                    tool.write_text(
                        '#!/bin/sh\n'
                        'printf "%s\\n" "$TEST_OUTPUT" >&2\n'
                        'if [ "$TEST_STATUS" = signal ]; then kill -TERM "$$"; fi\n'
                        'exit "$TEST_STATUS"\n'
                    )
                    tool.chmod(0o755)
                reports = [scratch / "recipe.txt", scratch / "package.txt"]
                args = [sys.executable, str(MODULE_PATH), "--run", "PKGBUILD", "pkg.tar.zst", *reports]
                if allow_helper:
                    args.append("--allow-pam-helper")
                result = subprocess.run(args, env=os.environ | {"PATH": str(scratch),
                                        "TEST_OUTPUT": output, "TEST_STATUS": status},
                                        text=True, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                for report in reports:
                    if status == "missing":
                        self.assertIn("Could not execute namcap", report.read_text())
                    else:
                        self.assertEqual(report.read_text(), output + "\n")


if __name__ == "__main__":
    unittest.main()
