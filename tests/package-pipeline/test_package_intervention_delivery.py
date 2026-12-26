import copy
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock
from types import SimpleNamespace

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[2] /
        "scripts/package-pipeline"),
)

from package_intervention_delivery import (
    Ledger, TITLE, BODY, MARKER, API, REPOSITORY,
    deliver, read_state, record_body, message, identity,
)

from selection_notification_io import (
    read_comments, post_comment, send_pushover,
)

LEDGER = Ledger(90, 500)


def plan(action="investigate_unsigned_validation"):
    data = dict(
        repository=REPOSITORY,
        run_id=100,
        run_attempt=1,
        revision="a" * 40,
        package="ghostty",
        disposition="new_action",
        action=action,
        url=f"https://github.com/{REPOSITORY}/actions/runs/100",
        notification_authorized=False,
    )

    if action == "investigate_unsigned_validation":
        data["fingerprint"] = "b" * 64

    if action in ("approve_maintain", "approve_restore"):
        data["package"] = None

    return data


def issue(count=0):
    return dict(
        id=500,
        number=90,
        url=f"{API}/issues/90",
        repository_url=API,
        state="open",
        title=TITLE,
        body=BODY,
        user={"login": "T4T3Z0R"},
        updated_at="2026-12-26T00:00:00Z",
        comments=count,
    )


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan()
        self.comments = []
        self.send = Mock(return_value="receipt-1")
        self.refresh = lambda: self.plan.copy()
        self.post = self.persist
        self.read = lambda n: copy.deepcopy(self.comments)

    def persist(self, number, body):
        self.assertEqual(number, LEDGER.number)

        comment = dict(
            id=len(self.comments) + 1,
            user={"login": "github-actions[bot]"},
            body=body,
            issue_url=f"{API}/issues/90",
        )

        self.comments.append(comment)
        return copy.deepcopy(comment)

    def execute(self, run_id=1000):
        return deliver(
            self.plan, run_id, LEDGER,
            read=self.read,
            post=self.post,
            recheck=self.refresh,
            send=self.send,
        )

    def test_delivery_dedup_and_new_attempt(self):
        self.assertEqual(self.execute(), "delivered")
        self.assertEqual(self.execute(1001), "already_delivered")

        self.plan["run_attempt"] = 2

        self.assertEqual(self.execute(1002), "delivered")
        self.assertEqual(self.send.call_count, 2)

    def test_distinct_action_and_run(self):
        self.assertEqual(self.execute(), "delivered")

        self.plan = plan("approve_publication")

        self.assertEqual(self.execute(), "delivered")

        self.plan.update(
            run_id=101,
            url=f"https://github.com/{REPOSITORY}/actions/runs/101",
        )

        self.assertEqual(self.execute(), "delivered")
        self.assertEqual(self.send.call_count, 3)

    def test_ambiguous_send_holds(self):
        self.send.side_effect = TimeoutError()

        self.assertEqual(self.execute(), "delivery_unconfirmed")
        self.assertEqual(self.execute(1001), "delivery_held")
        self.send.assert_called_once()

    def test_lost_claim_holds(self):
        def post(number, body):
            self.persist(number, body)
            raise TimeoutError()

        self.post = post

        self.assertEqual(self.execute(), "claim_unconfirmed")
        self.assertEqual(self.execute(1001), "delivery_held")
        self.send.assert_not_called()

    def test_lost_receipt_holds(self):
        def post(number, body):
            if self.comments:
                raise TimeoutError()
            return self.persist(number, body)

        self.post = post

        self.assertEqual(self.execute(), "receipt_unconfirmed")
        self.assertEqual(self.execute(1001), "delivery_held")
        self.send.assert_called_once()

    def test_changed_eligibility(self):
        self.refresh = (
            lambda: None if self.comments else self.plan.copy()
        )

        self.assertEqual(
            self.execute(), "eligibility_changed_after_claim"
        )

        self.send.assert_not_called()

    def test_duplicate_claim(self):
        for n in (1000, 1001):
            self.persist(
                90, record_body(self.plan, n, "claimed")
            )

        self.assertEqual(self.execute(), "history_unavailable")
        self.send.assert_not_called()

    def test_unmatched_receipt(self):
        self.persist(
            90,
            record_body(self.plan, 1000, "accepted", "receipt-1"),
        )

        self.assertEqual(self.execute(), "history_unavailable")

    def test_conflicting_identity_same_key(self):
        self.persist(
            90, record_body(self.plan, 1000, "claimed")
        )

        self.plan["revision"] = "c" * 40

        self.assertEqual(self.execute(), "history_unavailable")
        self.send.assert_not_called()

    def test_untrusted_comment_ignored(self):
        self.persist(
            90, record_body(self.plan, 1000, "claimed")
        )

        self.comments[0]["user"]["login"] = "external"

        self.assertEqual(self.execute(), "delivered")

    def test_bad_record_for_other_run_holds(self):
        self.persist(90, MARKER + "\n{}")

        self.assertEqual(self.execute(), "history_unavailable")
        self.send.assert_not_called()

    def test_admission_and_url_required(self):
        for change in (
            {"disposition": "publication_complete"},
            {"notification_authorized": True},
            {"url": "https://example.com"},
            {"action": None},
            {"run_attempt": True},
            {"fingerprint": "bad"},
        ):
            with self.subTest(change=change):
                self.plan = plan() | change

                self.assertEqual(
                    self.execute(), "invalid_plan"
                )

        self.send.assert_not_called()

    def test_each_action_message(self):
        for action in (
            "approve_maintain",
            "approve_restore",
            "approve_publication",
            "investigate_unsigned_validation",
        ):
            item = plan(action)

            self.assertEqual(message(item)["url"], item["url"])

            self.assertIn(
                "attempt 1", message(item)["message"]
            )


class LedgerTransportTests(unittest.TestCase):
    def test_identity_bound(self):
        self.assertEqual(LEDGER.snapshot(issue(), 90)[0], 500)

        for change in (
            {"id": 999},
            {"state": "closed"},
            {"body": "altered"},
            {"title": "altered"},
            {"pull_request": {}},
            {"user": {"login": "external"}},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                LEDGER.snapshot(issue() | change, 90)

    def test_ledger_read_and_post(self):
        body = record_body(plan(), 1000, "claimed")

        comment = dict(
            id=1,
            body=body,
            user={"login": "github-actions[bot]"},
            issue_url=f"{API}/issues/90",
        )

        reader = Mock(
            side_effect=[issue(1), [comment], issue(1)]
        )

        self.assertEqual(
            read_comments(90, read=reader, ledger=LEDGER),
            [comment],
        )

        writer = Mock(
            return_value=SimpleNamespace(
                stdout=json.dumps(comment).encode()
            )
        )

        self.assertEqual(
            post_comment(
                90, body,
                ledger=LEDGER,
                read=lambda _: issue(1),
                authorize=lambda: True,
                runner=writer,
                env={},
            ),
            comment,
        )

        writer.assert_called_once()

    def test_wrong_ledger_prevents_post(self):
        writer = Mock()

        with self.assertRaises(ValueError):
            post_comment(
                90,
                record_body(plan(), 1000, "claimed"),
                ledger=LEDGER,
                read=lambda _: issue() | {"id": 999},
                authorize=lambda: True,
                runner=writer,
            )

        writer.assert_not_called()

    def test_run_url_explicit_scope(self):
        runner = Mock(
            return_value=SimpleNamespace(
                stdout=b'{"status":1,"request":"receipt-1"}\n200'
            )
        )

        args = dict(
            authorize=lambda: True,
            app_token="synthetic-app",
            user_key="synthetic-user",
            runner=runner,
            env={},
        )

        with self.assertRaises(ValueError):
            send_pushover(message(plan()), **args)

        runner.assert_not_called()

        self.assertEqual(
            send_pushover(
                message(plan()),
                run_alert=True,
                **args,
            ),
            "receipt-1",
        )

        runner.assert_called_once()

        with self.assertRaises(ValueError):
            send_pushover(
                message(plan()) | {
                    "url": f"https://github.com/{REPOSITORY}/pull/74"
                },
                run_alert=True,
                **args,
            )

        runner.assert_called_once()


if __name__ == "__main__":
    unittest.main()
