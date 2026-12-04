import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ACTIONLINT = shutil.which("actionlint")


def run_actionlint(source):
    with tempfile.TemporaryDirectory() as directory:
        workflow = Path(directory) / "workflow.yml"
        workflow.write_text(source)
        return subprocess.run(
            [
                ACTIONLINT,
                "-ignore",
                'unexpected key "cache-mode" for "workflow" section',
                "-ignore",
                'unexpected key "queue" for "concurrency" section',
                str(workflow),
            ],
            capture_output=True,
            text=True,
        )


VALID = """\
name: compatibility
on: push
cache-mode: none
concurrency:
  group: compatibility
  cancel-in-progress: false
  queue: max
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: |
          set -euo pipefail
          printf '%s\\n' ok
"""


@unittest.skipUnless(ACTIONLINT, "actionlint is not installed")
class ActionlintCompatibilityTests(unittest.TestCase):
    def test_known_extensions_are_the_only_ignored_properties(self):
        result = run_actionlint(VALID)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unrelated_invalid_property_remains_detectable(self):
        result = run_actionlint(
            VALID.replace("cache-mode: none", "cache-mode: none\nnot-a-real-key: true")
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not-a-real-key", result.stdout + result.stderr)

    def test_shell_errors_remain_detectable(self):
        result = run_actionlint(
            VALID.replace(
                "printf '%s\\n' ok",
                "if true\n  printf '%s\\n' broken",
            )
        )
        self.assertNotEqual(result.returncode, 0)



    def test_shellcheck_is_available(self):
        self.assertIsNotNone(
            shutil.which("shellcheck"),
            "ShellCheck is required for workflow qualification",
        )

    def test_intentional_quoting_diagnostic_remains_detectable(self):
        result = run_actionlint(
            VALID.replace(
                "printf '%s\\n' ok",
                "echo '$literal'",
            )
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "SC2016", result.stdout + result.stderr
        )

    def test_unsafe_shell_expansion_remains_detectable(self):
        result = run_actionlint(
            VALID.replace(
                "printf '%s\\n' ok",
                "value='one two'\n          echo $value",
            )
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "SC2086", result.stdout + result.stderr
        )


if __name__ == "__main__":
    unittest.main()
