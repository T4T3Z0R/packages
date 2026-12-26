import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       "scripts/package-pipeline"))

from selection_owner_delivery import (
    MARKER, BOT, ACTION, REPOSITORY,
    deliver, message, read_state, record_body,
)


def fixture():
    return {
        "action": ACTION, "repository": REPOSITORY,
        "pr_id": 100, "pr_number": 74, "issue_number": 72,
        "package": "yazi", "selected": "v1.0.0", "candidate": "v1.1.0",
        "base": "a" * 40, "head": "b" * 40,
        "ci_run_id": 500, "draft": True,
    }


class Harness:
    def __init__(self):
        self.plan = fixture()
        self.comments = []
        self.sent = []
        self.read = lambda number: copy.deepcopy(self.comments)
        self.recheck = lambda: copy.deepcopy(self.plan)
        self.post = self.persist
        self.send = self.accept

    def persist(self, number, body):
        comment = {"id": len(self.comments) + 1,
                   "user": {"login": BOT}, "body": body}
        self.comments.append(comment)
        return copy.deepcopy(comment)

    def accept(self, payload):
        self.sent.append(payload)
        return "request-1"

    def run(self, run_id=1000):
        return deliver(self.plan, run_id, read=self.read,
                       post=self.post, recheck=self.recheck, send=self.send)


def fail(*args):
    raise OSError("synthetic failure")


class OwnerDeliveryTests(unittest.TestCase):
    def test_delivery_and_dedup(self):
        h = Harness()
        self.assertEqual(h.run(), "delivered")
        self.assertEqual(len(h.comments), 2)
        h.plan["ci_run_id"] = 501
        h.plan["draft"] = False
        self.assertEqual(h.run(1001), "already_delivered")
        self.assertEqual(len(h.sent), 1)

    def test_new_head(self):
        h = Harness()
        self.assertEqual(h.run(), "delivered")
        h.plan["head"] = "c" * 40
        self.assertEqual(h.run(1001), "delivered")
        self.assertEqual(len(h.sent), 2)

    def test_ambiguous_send(self):
        h = Harness()
        def send(payload):
            h.accept(payload)
            fail()
        h.send = send
        self.assertEqual(h.run(), "delivery_unconfirmed")
        self.assertEqual(h.run(1001), "delivery_held")
        self.assertEqual(len(h.sent), 1)

    def test_claim_response_lost(self):
        h = Harness()
        def post(number, body):
            h.persist(number, body)
            fail()
        h.post = post
        self.assertEqual(h.run(), "claim_unconfirmed")
        h.post = h.persist
        self.assertEqual(h.run(1001), "delivery_held")
        self.assertEqual(h.sent, [])

    def test_claim_write_fails(self):
        h = Harness()
        h.post = fail
        self.assertEqual(h.run(), "claim_unconfirmed")
        self.assertEqual(h.sent, [])
        self.assertEqual(h.comments, [])

    def test_receipt_response_lost(self):
        h = Harness()
        def post(number, body):
            comment = h.persist(number, body)
            if len(h.comments) == 2:
                fail()
            return comment
        h.post = post
        self.assertEqual(h.run(), "receipt_unconfirmed")
        self.assertEqual(h.run(1001), "already_delivered")
        self.assertEqual(len(h.sent), 1)

    def test_receipt_never_persisted(self):
        h = Harness()
        def post(number, body):
            if h.comments:
                fail()
            return h.persist(number, body)
        h.post = post
        self.assertEqual(h.run(), "receipt_unconfirmed")
        self.assertEqual(h.run(1001), "delivery_held")
        self.assertEqual(len(h.sent), 1)

    def test_missing_claim_readback(self):
        h = Harness()
        h.read = lambda number: []
        self.assertEqual(h.run(), "claim_unconfirmed")
        self.assertEqual(h.sent, [])

    def test_conflicting_claims(self):
        h = Harness()
        def post(number, body):
            result = h.persist(number, body)
            h.persist(number, record_body(h.plan, 999, "claimed"))
            return result
        h.post = post
        self.assertEqual(h.run(), "claim_unconfirmed")
        self.assertEqual(h.sent, [])

    def test_ineligible_before_claim(self):
        h = Harness()
        h.recheck = lambda: None
        self.assertEqual(h.run(), "ineligible")
        self.assertEqual(h.comments, [])

    def test_stale_after_claim(self):
        h = Harness()
        h.recheck = lambda: None if h.comments else h.plan.copy()
        self.assertEqual(h.run(), "eligibility_changed_after_claim")
        self.assertEqual(h.run(1001), "delivery_held")
        self.assertEqual(h.sent, [])

    def test_draft_and_ci_can_change(self):
        h = Harness()
        def refresh():
            fresh = h.plan.copy()
            fresh.update(draft=False, ci_run_id=501)
            return fresh
        h.recheck = refresh
        self.assertEqual(h.run(), "delivered")
        self.assertIn("/actions/runs/501", h.sent[0]["message"])
        self.assertNotIn("mark ready", h.sent[0]["message"])

    def test_untrusted_record_ignored(self):
        h = Harness()
        h.persist(74, record_body(h.plan, 1000, "claimed"))
        h.comments[0]["user"]["login"] = "external"
        self.assertEqual(h.run(), "delivered")

    def test_malformed_trusted_record_holds(self):
        h = Harness()
        for body in (MARKER + "\n{}", MARKER + "\nnot-json",
                     MARKER + '\n{"state":"claimed","state":"accepted"}'):
            with self.subTest(body=body):
                h.comments = []
                h.persist(74, body)
                self.assertEqual(h.run(), "history_unavailable")
        self.assertEqual(h.sent, [])

    def test_unmatched_receipt(self):
        h = Harness()
        h.persist(74, record_body(h.plan, 1000, "accepted", "request-1"))
        self.assertEqual(h.run(), "history_unavailable")
        self.assertEqual(h.sent, [])

    def test_wrong_pr_identity(self):
        h = Harness()
        wrong = dict(h.plan, pr_id=999)
        h.persist(74, record_body(wrong, 1000, "claimed"))
        self.assertEqual(h.run(), "history_unavailable")
        self.assertEqual(h.sent, [])

    def test_read_failure(self):
        h = Harness()
        h.read = fail
        self.assertEqual(h.run(), "history_unavailable")
        self.assertEqual(h.sent, [])

    def test_invalid_receipt(self):
        h = Harness()
        h.send = lambda payload: None
        self.assertEqual(h.run(), "delivery_unconfirmed")
        self.assertEqual(h.run(1001), "delivery_held")

    def test_invalid_plan(self):
        h = Harness()
        h.plan["head"] = "bad"
        self.assertEqual(h.run(), "invalid_plan")
        self.assertEqual(h.sent, [])

    def test_message_links(self):
        data = message(fixture())
        self.assertEqual(data["url"], f"https://github.com/{REPOSITORY}/pull/74")
        self.assertIn("/actions/runs/500", data["message"])
        self.assertIn("mark ready", data["message"])


if __name__ == "__main__":
    unittest.main()
