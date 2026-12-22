import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

import report_upstream


class UpstreamReportTests(unittest.TestCase):
    def config(self, policy, source, status="approved"):
        return {
            "upstream": "example/project",
            "release_policy": policy,
            "source_ref": source,
            "status": status,
            "auto_publish": False,
        }

    def test_unapproved_package_is_excluded(self):
        manifest = {
            "packages": {
                "yazi": self.config(
                    "stable-tag", "v26.9.1", "candidate"
                )
            }
        }

        def no_network(url):
            self.fail(f"Unexpected network call: {url}")

        self.assertEqual(
            report_upstream.report(manifest, fetch=no_network), []
        )

    def test_unchanged_stable_release(self):
        manifest = {
            "packages": {
                "ghostty": self.config("stable-tag", "v1.4.0")
            }
        }

        def fetch(url):
            return {
                "tag_name": "v1.4.0",
                "draft": False,
                "prerelease": False,
            }

        # No comparison is required for an identical source ref.
        result = report_upstream.report(
            manifest, fetch=fetch
        )
        self.assertEqual(result[0]["status"], "unchanged")

    def test_newer_stable_release(self):
        manifest = {
            "packages": {
                "ghostty": self.config("stable-tag", "v1.4.0")
            }
        }

        def fetch(url):
            return {
                "tag_name": "v1.4.1",
                "draft": False,
                "prerelease": False,
            }

        # Use the real Arch vercmp implementation in CI.
        result = report_upstream.report(
            manifest, fetch=fetch
        )

        self.assertEqual(result[0]["status"], "update")
        self.assertEqual(result[0]["candidate"], "v1.4.1")

    def test_newer_development_commit(self):
        old = "a" * 40
        new = "b" * 40
        manifest = {
            "packages": {
                "wezterm": self.config(
                    "development-commit", old
                )
            }
        }
        checked = []

        def fetch(url):
            if url.endswith("/example/project"):
                return {"default_branch": "main"}
            return {"sha": new}

        def ancestry(upstream, selected, candidate):
            checked.append((upstream, selected, candidate))
            return True

        result = report_upstream.report(
            manifest, fetch=fetch, ancestry_check=ancestry
        )

        self.assertEqual(result[0]["status"], "update")
        self.assertEqual(
            checked, [("example/project", old, new)]
        )

    def test_divergent_development_commit_is_blocked(self):
        manifest = {
            "packages": {
                "wezterm": self.config(
                    "development-commit", "a" * 40
                )
            }
        }

        def fetch(url):
            if url.endswith("/example/project"):
                return {"default_branch": "main"}
            return {"sha": "b" * 40}

        result = report_upstream.report(
            manifest,
            fetch=fetch,
            ancestry_check=lambda *args: False,
        )

        self.assertEqual(result[0]["status"], "blocked")

    def test_unchanged_commit_skips_ancestry(self):
        selected = "a" * 40
        manifest = {
            "packages": {
                "wezterm": self.config(
                    "development-commit", selected
                )
            }
        }

        def fetch(url):
            if url.endswith("/example/project"):
                return {"default_branch": "main"}
            return {"sha": selected}

        def no_git(*args):
            self.fail("Unchanged source fetched Git history")

        result = report_upstream.report(
            manifest, fetch=fetch, ancestry_check=no_git
        )
        self.assertEqual(result[0]["status"], "unchanged")

    def test_scoped_discovery_ignores_unrelated_upstream_failure(self):
        manifest = {"packages": {
            "ghostty": self.config("stable-tag", "v1.4.0"),
            "broot": dict(self.config("stable-tag", "v1.0.0"), upstream="other/project"),
        }}
        calls = []

        def fetch(url):
            calls.append(url)
            if "/other/project/" in url:
                raise TimeoutError("unrelated upstream unavailable")
            return {"tag_name": "v1.4.0", "draft": False, "prerelease": False}

        rows = report_upstream.report(manifest, package="ghostty", fetch=fetch)
        self.assertEqual([row["package"] for row in rows], ["ghostty"])
        self.assertEqual(calls, ["https://api.github.com/repos/example/project/releases/latest"])

    def test_scoped_unknown_unapproved_and_automatic_publish_fail_before_fetch(self):
        manifest = {"packages": {
            "ghostty": self.config("stable-tag", "v1.4.0", "candidate"),
            "broot": dict(self.config("stable-tag", "v1.0.0"), auto_publish=True),
        }}
        for package in ("missing", "ghostty", "broot"):
            with self.subTest(package=package), self.assertRaises(ValueError):
                report_upstream.report(manifest, package=package, fetch=lambda url: self.fail(url))

    def test_ancestry_fetch_timeout_is_bounded_and_fails_closed(self):
        def run(args, **kwargs):
            self.assertTrue(kwargs["check"])
            if "fetch" in args:
                self.assertEqual(kwargs["timeout"], 120)
                self.assertEqual(kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
                self.assertIn("--filter=blob:none", args)
                self.assertIn("--no-tags", args)
                self.assertEqual(args[-2:], ["a" * 40, "b" * 40])
                raise subprocess.TimeoutExpired(args, kwargs["timeout"])
            self.assertEqual(kwargs["timeout"], 10)

        with patch.object(report_upstream.subprocess, "run", side_effect=run) as calls, \
                patch.object(report_upstream.resolve_candidate, "descendant_of") as verify:
            with self.assertRaises(subprocess.TimeoutExpired):
                report_upstream.git_ancestry("example/project", "a" * 40, "b" * 40)
            self.assertEqual(calls.call_count, 3)
            verify.assert_not_called()

    def test_auto_publish_is_rejected(self):
        config = self.config("stable-tag", "v1.4.0")
        config["auto_publish"] = True
        with self.assertRaises(ValueError):
            report_upstream.report({
                "packages": {"ghostty": config}
            }, fetch=lambda url: None)


    def test_scheduled_failures_do_not_hide_healthy_update(self):
        manifest = {"packages": {}}
        for name in ("healthy", "timeout", "malformed"):
            config = self.config("reviewed-commit", "a" * 40)
            config["upstream"] = f"example/{name}"
            manifest["packages"][name] = config

        calls = []

        def fetch(url):
            calls.append(url)
            if "/timeout" in url:
                raise TimeoutError("synthetic timeout")
            if "/malformed" in url:
                return []
            if url.endswith("/healthy"):
                return {"default_branch": "main"}
            return {"sha": "b" * 40}

        rows = {
            row["package"]: row
            for row in report_upstream.report(
                manifest, fetch=fetch, isolate_failures=True,
            )
        }

        self.assertEqual(rows["healthy"]["status"], "update")
        for name in ("timeout", "malformed"):
            self.assertEqual(rows[name]["status"], "blocked")
            self.assertEqual(rows[name]["reason"], "discovery-error")
            self.assertEqual(rows[name]["candidate"], "a" * 40)

        self.assertEqual(len(calls), 4)

    def test_scheduled_isolation_is_not_the_strict_default(self):
        manifest = {"packages": {
            "ghostty": self.config("stable-tag", "v1.4.0"),
        }}

        def fetch(url):
            raise TimeoutError("synthetic timeout")

        with self.assertRaises(TimeoutError):
            report_upstream.report(manifest, fetch=fetch)

    def test_scheduled_isolation_cannot_allow_automatic_publication(self):
        config = self.config("stable-tag", "v1.4.0")
        config["auto_publish"] = True

        with self.assertRaisesRegex(ValueError, "automatic publication"):
            report_upstream.report(
                {"packages": {"ghostty": config}},
                isolate_failures=True,
                fetch=lambda url: self.fail("Unexpected network access"),
            )


if __name__ == "__main__":
    unittest.main()
