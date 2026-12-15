import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/check-package-upstream.yml"


class ScheduledNotificationTests(unittest.TestCase):
    def setUp(self):
        self.discovery, self.writer = WORKFLOW.read_text().split("  write-reviews:\n", 1)
        self.step = self.writer.split("      - name: Notify verified pending candidate reviews\n", 1)[1].split(
            "      - name: Upload scheduled review evidence\n", 1
        )[0]

    def test_schedule_only_and_serialization(self):
        for guard in ("github.event_name == 'schedule'", "group: package-candidate-issue-writes",
                      "cancel-in-progress: false", "queue: max", "issues: write",
                      'test "$GITHUB_RUN_ATTEMPT" = 1'):
            self.assertIn(guard, self.writer)

    def test_notification_uses_fresh_upstream_and_independent_issue_verification(self):
        self.assertIn("id: revalidate", self.writer)
        self.assertIn("!cancelled() && steps.revalidate.outcome == 'success'", self.step)
        self.assertIn("--scheduled-report fresh-upstream-report.json", self.step)
        self.assertIn("steps.upstream.outcome == 'success'", self.discovery)
        self.assertIn("needs.discover.outputs.report == 'success'", self.writer)
        # History failure can stop issue writes without stopping notification
        # of an independently verified existing issue.
        self.assertIn("success() && needs.discover.result == 'success'", self.writer)
        self.assertNotIn("needs.discover.result", self.step)

    def test_credentials_and_delivery_evidence(self):
        for name in ("PUSHOVER_APP_TOKEN", "PUSHOVER_USER_KEY", "CANDIDATE_NOTIFICATION_WRITE_ENABLED"):
            self.assertNotIn(name, self.discovery)
            self.assertEqual(self.writer.count(name + ":"), 1)
            self.assertIn(name + ":", self.step)
        self.assertIn("GH_TOKEN: ${{ github.token }}", self.step)
        self.assertIn("notification-result.json", self.step)
        self.assertIn("notification-result.json", self.writer.split("Upload scheduled review evidence")[1])
