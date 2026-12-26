import copy
import json
import subprocess
import sys
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs

sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] /
           "scripts/package-pipeline")
)

from selection_notification_io import (
    API_REPO,
    ENDPOINT_PREFIX,
    github_get,
    read_comments,
    post_comment,
    send_pushover,
)

from selection_owner_delivery import (
    BOT, deliver, message, record_body,
)

from test_selection_owner_delivery import fixture

ENV = {
    "PATH": "/usr/bin",
    "LANG": "C",
    "GH_TOKEN": "synthetic-github-token",
    "GITHUB_TOKEN": "synthetic-secondary-token",
    "PUSHOVER_APP_TOKEN": "synthetic-app",
    "PUSHOVER_USER_KEY": "synthetic-user",
}

NUMBER = 74
ENDPOINT = f"{ENDPOINT_PREFIX}issues/{NUMBER}"


def issue(count=0):
    return {
        "id": 200,
        "number": NUMBER,
        "url": f"{API_REPO}/issues/{NUMBER}",
        "repository_url": API_REPO,
        "pull_request": {
            "url": f"{API_REPO}/pulls/{NUMBER}",
        },
        "state": "open",
        "updated_at": "2026-12-26T01:00:00Z",
        "comments": count,
    }


def comment(number, body="ordinary comment"):
    return {
        "id": number,
        "issue_url": f"{API_REPO}/issues/{NUMBER}",
        "user": {"login": BOT},
        "body": body,
    }


def json_response(value):
    return SimpleNamespace(
        stdout=json.dumps(value).encode()
    )


class ReadAdapterTests(unittest.TestCase):
    def test_github_get_is_read_only(self):
        runner = Mock(return_value=json_response(issue()))

        self.assertEqual(
            github_get(ENDPOINT, runner=runner, env=ENV),
            issue(),
        )

        runner.assert_called_once()

        command = runner.call_args.args[0]
        kwargs = runner.call_args.kwargs

        self.assertIn("GET", command)
        self.assertEqual(kwargs["timeout"], 30)
        self.assertEqual(kwargs["env"]["GH_TOKEN"], ENV["GH_TOKEN"])
        self.assertNotIn("PUSHOVER_APP_TOKEN", kwargs["env"])
        self.assertNotIn("PUSHOVER_USER_KEY", kwargs["env"])

        self.assertEqual(
            kwargs["env"]["GH_PROMPT_DISABLED"], "1"
        )

    def test_foreign_repository_rejected(self):
        runner = Mock()

        with self.assertRaises(ValueError):
            github_get(
                "repos/other/repo/issues/1",
                runner=runner,
            )

        runner.assert_not_called()

    def test_empty_comments_reconfirmed(self):
        read = Mock(side_effect=[issue(), issue()])

        self.assertEqual(read_comments(NUMBER, read=read), [])
        self.assertEqual(read.call_count, 2)

    def test_complete_paginated_history(self):
        first = [comment(i) for i in range(1, 101)]
        second = [comment(i) for i in range(101, 103)]

        read = Mock(side_effect=[
            issue(102), first, second, issue(102),
        ])

        self.assertEqual(
            read_comments(NUMBER, read=read),
            first + second,
        )

        self.assertEqual(read.call_count, 4)
        self.assertIn(
            "page=2",
            read.call_args_list[2].args[0],
        )

    def test_short_page_rejected(self):
        read = Mock(side_effect=[
            issue(2), [comment(1)],
        ])

        with self.assertRaises(ValueError):
            read_comments(NUMBER, read=read)

    def test_duplicate_comments_rejected(self):
        read = Mock(side_effect=[
            issue(2), [comment(1), comment(1)],
        ])

        with self.assertRaises(ValueError):
            read_comments(NUMBER, read=read)

    def test_comment_destination_rejected(self):
        wrong = comment(1)
        wrong["issue_url"] = f"{API_REPO}/issues/999"

        read = Mock(side_effect=[issue(1), [wrong]])

        with self.assertRaises(ValueError):
            read_comments(NUMBER, read=read)

    def test_inventory_change_rejected(self):
        for changed in (
            issue(2),
            issue(1) | {"state": "closed"},
            issue(1) | {"updated_at": "changed"},
            issue(1) | {"id": 999},
        ):
            with self.subTest(changed=changed):
                read = Mock(side_effect=[
                    issue(1), [comment(1)], changed,
                ])

                with self.assertRaises(ValueError):
                    read_comments(NUMBER, read=read)

    def test_non_pr_issue_rejected(self):
        data = issue()
        data.pop("pull_request")

        read = Mock(return_value=data)

        with self.assertRaises(ValueError):
            read_comments(NUMBER, read=read)

    def test_invalid_json_rejected(self):
        for raw in (
            b"",
            b"not-json",
            b'{"id":1,"id":2}',
        ):
            runner = Mock(
                return_value=SimpleNamespace(stdout=raw)
            )

            with self.assertRaises(ValueError):
                github_get(ENDPOINT, runner=runner)


class WriteAdapterTests(unittest.TestCase):
    def setUp(self):
        self.plan = fixture()
        self.body = record_body(self.plan, 1000, "claimed")
        self.payload = message(self.plan)
        self.authorize = Mock(return_value=True)

    def test_comment_post(self):
        posted = comment(1, self.body)
        runner = Mock(return_value=json_response(posted))

        result = post_comment(
            NUMBER, self.body,
            authorize=self.authorize,
            runner=runner, env=ENV,
        )

        self.assertEqual(result, posted)
        self.authorize.assert_called_once()
        runner.assert_called_once()

        command = runner.call_args.args[0]
        kwargs = runner.call_args.kwargs

        self.assertIn("POST", command)
        self.assertIn("--input", command)
        self.assertNotIn(self.body, command)

        self.assertEqual(
            json.loads(kwargs["input"]),
            {"body": self.body},
        )

        self.assertNotIn(
            "PUSHOVER_APP_TOKEN", kwargs["env"]
        )

    def test_comment_authorization_required(self):
        runner = Mock()

        with self.assertRaises(ValueError):
            post_comment(
                NUMBER, self.body,
                authorize=lambda: False,
                runner=runner,
            )

        runner.assert_not_called()

    def test_wrong_comment_response_rejected(self):
        for changed in (
            {"id": 0},
            {"body": "modified"},
            {"user": {"login": "unknown"}},
            {"issue_url": f"{API_REPO}/issues/999"},
        ):
            runner = Mock(return_value=json_response(
                comment(1, self.body) | changed
            ))

            with self.assertRaises(ValueError):
                post_comment(
                    NUMBER, self.body,
                    authorize=self.authorize,
                    runner=runner,
                )

            runner.assert_called_once()

    def send(self, runner, payload=None, authorize=None):
        return send_pushover(
            self.payload if payload is None else payload,
            authorize=self.authorize if authorize is None else authorize,
            app_token=ENV["PUSHOVER_APP_TOKEN"],
            user_key=ENV["PUSHOVER_USER_KEY"],
            runner=runner,
            env=ENV,
        )

    def test_pushover_transport_isolation(self):
        runner = Mock(return_value=SimpleNamespace(
            stdout=b'{"status":1,"request":"request-1"}\n200',
        ))

        self.assertEqual(self.send(runner), "request-1")

        runner.assert_called_once()

        command = runner.call_args.args[0]
        kwargs = runner.call_args.kwargs

        self.assertEqual(command[:2], ["curl", "-q"])
        self.assertEqual(
            command[command.index("--retry") + 1], "0"
        )
        self.assertNotIn("--location", command)
        self.assertNotIn("-k", command)

        for secret in (
            ENV["GH_TOKEN"],
            ENV["GITHUB_TOKEN"],
            ENV["PUSHOVER_APP_TOKEN"],
            ENV["PUSHOVER_USER_KEY"],
        ):
            self.assertNotIn(secret, " ".join(command))
            self.assertNotIn(secret, kwargs["env"].values())

        self.assertEqual(
            kwargs["env"], {"PATH": "/usr/bin", "LANG": "C"}
        )

        form = parse_qs(kwargs["input"].decode())

        self.assertEqual(
            form["token"], [ENV["PUSHOVER_APP_TOKEN"]]
        )
        self.assertEqual(form["url"], [self.payload["url"]])
        self.assertEqual(kwargs["timeout"], 20)

    def test_pushover_authorization_required(self):
        runner = Mock()

        with self.assertRaises(ValueError):
            self.send(runner, authorize=lambda: False)

        runner.assert_not_called()

    def test_invalid_payload_never_sends(self):
        for changed in (
            {"url": "https://example.com"},
            {"message": "x" * 1025},
            {"title": ""},
            {"unexpected": "field"},
        ):
            runner = Mock()

            with self.assertRaises(ValueError):
                self.send(runner, self.payload | changed)

            runner.assert_not_called()

    def test_invalid_acceptance_never_retries(self):
        responses = (
            b'{"status":0,"request":"abc"}\n200',
            b'{"status":true,"request":"abc"}\n200',
            b'{"status":1,"request":"abc"}\n202',
            b'{"status":1,"request":"bad receipt"}\n200',
            b'{"status":1,"status":0,"request":"abc"}\n200',
            b'{"status":1}\n200',
            b'x' * 65541,
        )

        for raw in responses:
            runner = Mock(
                return_value=SimpleNamespace(stdout=raw)
            )

            with self.assertRaises(ValueError):
                self.send(runner)

            runner.assert_called_once()

    def test_ambiguous_timeout_never_retries(self):
        runner = Mock(side_effect=subprocess.TimeoutExpired(
            "curl", 20
        ))

        with self.assertRaises(subprocess.TimeoutExpired):
            self.send(runner)

        runner.assert_called_once()

    def test_transport_integrates_with_delivery_state(self):
        comments = []
        sent = Mock(return_value=SimpleNamespace(
            stdout=b'{"status":1,"request":"request-1"}\n200',
        ))

        def reader(endpoint):
            if endpoint == ENDPOINT:
                return issue(len(comments))

            if endpoint == (
                ENDPOINT + "/comments?per_page=100&page=1"
            ):
                return copy.deepcopy(comments)

            raise AssertionError(endpoint)

        def writer(command, **kwargs):
            body = json.loads(kwargs["input"])["body"]

            item = comment(len(comments) + 1, body)
            comments.append(item)

            return json_response(item)

        def post(number, body):
            return post_comment(
                number, body,
                authorize=self.authorize,
                runner=writer, env=ENV,
            )

        def run(run_id):
            return deliver(
                self.plan, run_id,
                read=lambda n: read_comments(n, read=reader),
                post=post,
                recheck=lambda: copy.deepcopy(self.plan),
                send=lambda payload: self.send(sent, payload),
            )

        self.assertEqual(run(1000), "delivered")
        self.assertEqual(run(1001), "already_delivered")
        self.assertEqual(len(comments), 2)
        sent.assert_called_once()


if __name__ == "__main__":
    unittest.main()
