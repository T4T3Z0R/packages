import json
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from candidate_notification_io import (
    authorize, deliver_batch, post_receipt, scheduled_targets, send_pushover,
)
from candidate_notification_state import (
    COMMENT_MARKER, ISSUE_MARKER, TRUSTED_AUTHOR, record_body,
)

REPO = "T4T3Z0R/packages"
SHA = "a" * 40
TARGET = {"issue_number": 42, "package": "ghostty", "candidate": "v1.5.0"}
BODY = "\n".join((ISSUE_MARKER, "- Package: `ghostty`", "- Selected: `v1.4.0`", "- Candidate: `v1.5.0`"))
TITLE = "Package candidate: ghostty @ v1.5.0"
REGISTRY = {"ghostty": {"status": "approved", "auto_publish": False, "source_ref": "v1.4.0"}}


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.endpoint = f"repos/{REPO}/issues/42"
        self.comment_endpoint = self.endpoint + "/comments?per_page=100&page=1"
        self.comments = []
        self.issue = {"number": 42, "id": 142, "user": {"login": TRUSTED_AUTHOR}, "state": "open",
                      "title": TITLE, "body": BODY, "labels": []}
        self.calls = []
        self.send = Mock(return_value="pushover-123")
        self.post = Mock()

    def read(self, endpoint):
        self.calls.append(endpoint)
        if endpoint == self.endpoint:
            return self.issue | {"comments": len(self.comments)}
        if endpoint == self.comment_endpoint:
            return self.comments
        if endpoint == f"repos/{REPO}/issues/43":
            return self.issue | {"number": 43, "comments": 0}
        raise AssertionError(endpoint)

    def deliver(self, *targets):
        return deliver_batch(targets or [TARGET], REGISTRY, 123, read=self.read, send=self.send, post=self.post)

    def comment(self, body, identity=1, user=TRUSTED_AUTHOR):
        return {"id": identity, "user": {"login": user}, "body": body}

    def historical(self, state):
        body = COMMENT_MARKER + "\n" + json.dumps({
            "state": state, "issue_number": 42, "package": "ghostty",
            "candidate": "v1.5.0", "run_id": 99,
        })
        return self.comment(body, 1 if state == "claimed" else 2)

    def test_deliver_without_claim_or_outbox_rescan(self):
        self.assertEqual(self.deliver(), [{"issue_number": 42, "outcome": "delivered"}])
        self.assertEqual(self.calls, [self.endpoint])
        self.send.assert_called_once_with(42, "ghostty", "v1.5.0")
        self.post.assert_called_once_with(42, record_body(42, "ghostty", "v1.5.0", 123, "pushover-123"))

    def test_existing_trusted_receipt_skips_delivery(self):
        self.comments.append(self.comment(record_body(42, "ghostty", "v1.5.0", 10, "abc")))
        self.assertEqual(self.deliver()[0]["outcome"], "already_delivered")
        self.assertEqual(self.calls, [self.endpoint, self.comment_endpoint])
        self.send.assert_not_called()
        self.post.assert_not_called()

    def test_historical_acceptance_without_request_id_is_preserved(self):
        self.comments.extend([self.historical("claimed"), self.historical("accepted")])
        self.assertEqual(self.deliver()[0]["outcome"], "already_delivered")
        self.send.assert_not_called()

    def test_claim_only_and_forged_receipt_do_not_block_delivery(self):
        self.comments.extend([
            self.historical("claimed"),
            self.comment(record_body(42, "ghostty", "v1.5.0", 10, "abc"), 2, "untrusted"),
            self.comment(COMMENT_MARKER + "\ninvalid", 3, "untrusted"),
        ])
        self.assertEqual(self.deliver()[0]["outcome"], "delivered")
        self.send.assert_called_once()

    def test_trusted_malformed_record_isolated_to_issue(self):
        self.comments.append(self.comment(COMMENT_MARKER + "\ninvalid"))
        self.assertEqual(
            [row["outcome"] for row in self.deliver(TARGET, TARGET | {"issue_number": 43})],
            ["issue_verification_failed", "delivered"],
        )
        self.send.assert_called_once_with(43, "ghostty", "v1.5.0")

    def test_read_failure_and_ineligible_records_do_not_send(self):
        for change, outcome in (
            ({"number": 100}, "issue_verification_failed"),
            ({"title": "A different candidate"}, "issue_verification_failed"),
            ({"body": BODY.replace("v1.4.0", "v1.3.0")}, "issue_verification_failed"),
            ({"user": {"login": "untrusted"}}, "ineligible"),
            ({"pull_request": {}}, "ineligible"),
            ({"state": "closed"}, "ineligible"),
            ({"labels": [{"name": "candidate:approved"}]}, "ineligible"),
        ):
            with self.subTest(change=change):
                previous = self.issue
                self.issue = previous | change
                self.assertEqual(self.deliver()[0]["outcome"], outcome)
                self.issue = previous
        self.send.assert_not_called()
        self.post.assert_not_called()

    def test_delivery_and_receipt_failures_are_never_retried_in_same_run(self):
        self.send.side_effect = TimeoutError("ambiguous delivery")
        self.assertEqual(self.deliver()[0]["outcome"], "delivery_unconfirmed")
        self.send.assert_called_once()
        self.post.assert_not_called()

        self.send.side_effect = None
        self.post.side_effect = TimeoutError("ambiguous write")
        self.assertEqual(self.deliver()[0]["outcome"], "receipt_unconfirmed")
        self.post.assert_called_once()
        self.post.side_effect = None
        self.assertEqual(self.deliver()[0]["outcome"], "delivered")

    def test_scheduled_selection_ignores_prs_and_untrusted_matching_titles(self):
        reader = Mock(return_value=[
            self.issue | {"number": 99, "id": 199, "pull_request": {}},
            self.issue | {"number": 98, "id": 198, "user": {"login": "untrusted"}},
            self.issue,
        ])
        proposals = [TARGET | {"title": TITLE}]
        self.assertEqual(scheduled_targets(proposals, reader), [TARGET])
        reader.assert_called_once()


class AdapterTests(unittest.TestCase):
    def test_authorization(self):
        env = {
            "CANDIDATE_NOTIFICATION_WRITE_ENABLED": "1", "GITHUB_EVENT_NAME": "schedule",
            "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_RUN_ID": "123", "GITHUB_SHA": SHA, "GH_TOKEN": "test",
            "PUSHOVER_APP_TOKEN": "test", "PUSHOVER_USER_KEY": "test",
        }
        read = Mock(return_value={"commit": {"sha": SHA}})
        checkout = Mock(return_value=SHA)
        self.assertEqual(authorize(env, read=read, checkout=checkout), 123)
        read.assert_called_once_with(f"repos/{REPO}/branches/main")
        manual = env | {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_ACTOR": "T4T3Z0R",
                        "GITHUB_TRIGGERING_ACTOR": "T4T3Z0R", "REQUESTED_CONFIRMATION": "CREATE REVIEW ISSUE"}
        self.assertEqual(authorize(manual, read=read, checkout=checkout), 123)
        for original, key, value in (
            (env, "GITHUB_RUN_ATTEMPT", "2"), (env, "GITHUB_REF", "refs/heads/feature"),
            (env, "GITHUB_REPOSITORY", "other/repo"), (env, "GITHUB_EVENT_NAME", "push"),
            (manual, "GITHUB_ACTOR", "untrusted"), (manual, "GITHUB_TRIGGERING_ACTOR", "untrusted"),
            (manual, "REQUESTED_CONFIRMATION", ""), (env, "PUSHOVER_APP_TOKEN", ""),
        ):
            read.reset_mock()
            with self.subTest(key=key), self.assertRaises(ValueError):
                authorize(original | {key: value}, read=read, checkout=checkout)
            read.assert_not_called()
        read.return_value = {"commit": {"sha": "b" * 40}}
        with self.assertRaisesRegex(ValueError, "revision"):
            authorize(env, read=read, checkout=checkout)

    def test_comment_checks_response_without_additional_calls(self):
        body = record_body(42, "ghostty", "v1.5.0", 10, "abc")
        for response in ({"id": 100, "user": {"login": TRUSTED_AUTHOR}, "body": body}, {}):
            run = Mock(return_value=SimpleNamespace(stdout=json.dumps(response)))
            if response:
                post_receipt(42, body, runner=run)
            else:
                with self.assertRaises(ValueError):
                    post_receipt(42, body, runner=run)
            run.assert_called_once()
            self.assertEqual(run.call_args.kwargs["timeout"], 30)

    def test_pushover_uses_stdin_time_and_response_size_bounds(self):
        run = Mock(return_value=SimpleNamespace(stdout=b'{"status":1,"request":"abc"}\n200'))
        self.assertEqual(send_pushover(42, "ghostty", "v1.5.0", app_token="app-secret", user_key="user-secret", runner=run), "abc")
        run.assert_called_once()
        command, = run.call_args.args
        self.assertNotIn("app-secret", " ".join(command))
        self.assertNotIn("user-secret", " ".join(command))
        self.assertEqual(command[command.index("--max-time") + 1], "15")
        self.assertEqual(command[command.index("--max-filesize") + 1], "65536")
        form = parse_qs(run.call_args.kwargs["input"].decode())
        self.assertEqual(form["token"], ["app-secret"])
        self.assertEqual(form["url"], [f"https://github.com/{REPO}/issues/42"])

    def test_pushover_rejection_and_timeout(self):
        run = Mock()
        for body in (b'{"status":0,"request":"abc"}\n200', b'{"status":1,"request":"abc"}\n202',
                     b'{"status":true,"request":"abc"}\n200', b'{"status":1,"request":"malformed ID"}\n200'):
            run.return_value = SimpleNamespace(stdout=body)
            with self.subTest(body=body), self.assertRaises(ValueError):
                send_pushover(42, "ghostty", "v1.5.0", app_token="app", user_key="user", runner=run)
        run.side_effect = subprocess.TimeoutExpired("curl", 20)
        with self.assertRaises(subprocess.TimeoutExpired):
            send_pushover(42, "ghostty", "v1.5.0", app_token="app", user_key="user", runner=run)
