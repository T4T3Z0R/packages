"""Historical maintenance with offline API evidence and exact journal mutations."""

import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from publication_fixture import API, RECOVERY_ID, RECOVERY_TAG, live, remote_asset
from protected_workflow import REPO, REPOSITORY_ID
from publication_recovery import RecoveryStore
from test_release_approval_policy import BRANCHES, ENV

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/package-pipeline/maintain-history.py"

SPEC = importlib.util.spec_from_file_location(
    "history_maintenance", SCRIPT
)
maintenance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(maintenance)

publisher = maintenance.publisher

PACKAGE = "noctalia-greeter-t4t3z0r"
RELEASE = "arch-history-" + PACKAGE
FILE = PACKAGE + "-1.7.0-1-x86_64.pkg.tar.zst"
RUN = f"{REPO}/actions/runs/25"
ATTEMPT = f"{RUN}/attempts/1"
JOBS = f"{ATTEMPT}/jobs?per_page=100&page=1"
REGISTRATION = f"{REPO}/actions/workflows/maintain-package-history.yml"
BRANCH = f"{REPO}/branches/main"
ENVIRONMENT = f"{REPO}/environments/arch-repo-publish"
APPROVALS = f"{RUN}/approvals"


def allow_fixture_recovery():
    pass


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = {
            "repository": live.REPOSITORY,
            "release": RELEASE,
            "release_id": 300,
            "assets": {
                FILE: {"id": 200},
                FILE + ".sig": {"id": 201},
            },
        }

        self.journal = {
            "journal": {
                "retain": 3, "package": PACKAGE, "snapshot": copy.deepcopy(self.snapshot),
                "delete": [{"name": FILE.replace("1.7.0", "1.6.0"), "id": 300}],
            },
            "journal_asset": {"id": 999},
            "state": {
                "state": "interrupted",
                "completed": 0,
                "remaining": [{"id": 300}],
            },
        }

    def inspect(self, recover=False, pending=False):
        if pending:
            self.snapshot["assets"][
                publisher.JOURNAL_NAME
            ] = self.journal["journal_asset"]

        with (
            patch.object(
                publisher, "history_snapshot",
                return_value=self.snapshot,
            ),
            patch.object(
                publisher, "require_unchanged_snapshot",
                return_value=self.snapshot,
            ),
            patch.object(
                publisher, "load_pruning_journal",
                return_value=self.journal,
            ) as load,
            patch.object(
                publisher, "execute_pruning_transaction",
                return_value={
                    "state": "complete", "deleted": 1,
                },
            ) as execute,
            patch.object(
                publisher, "prune_verified_history"
            ) as new_pruning,
        ):
            result = maintenance.maintain_package(
                PACKAGE, 3, before_recovery=allow_fixture_recovery if recover else None
            )

            new_pruning.assert_not_called()

            if pending:
                load.assert_called_once_with(RELEASE)
            else:
                load.assert_not_called()

            if pending and recover:
                execute.assert_called_once_with(
                    RELEASE, expected=self.journal, before_mutation=allow_fixture_recovery,
                    recovery_guard=None,
                )
            else:
                execute.assert_not_called()

        return result

    def test_clean_history_inspection(self):
        result = self.inspect()

        self.assertEqual(result["state"], "clean")
        self.assertEqual(result["archived_versions"], 1)
        self.assertFalse(result["over_limit"])

    def test_clean_history_recovery_is_noop(self):
        result = self.inspect(recover=True)

        self.assertEqual(result["state"], "clean")

    def test_pending_inspection_never_executes(self):
        result = self.inspect(pending=True)

        self.assertEqual(result["state"], "pending")
        self.assertEqual(result["remaining_assets"], 1)

    def test_pending_recovery_uses_existing_authorization(self):
        result = self.inspect(
            pending=True, recover=True
        )

        self.assertEqual(result["state"], "recovered")
        self.assertEqual(result["deleted_assets"], 1)

    def test_changed_policy_blocks_recovery(self):
        self.journal["journal"]["retain"] = 2

        with self.assertRaisesRegex(
            maintenance.RecoveryStopped, "policy changed"
        ):
            self.inspect(pending=True, recover=True)

    def test_incomplete_pair_without_journal_rejected(self):
        del self.snapshot["assets"][FILE + ".sig"]

        with self.assertRaisesRegex(
            ValueError, "Incomplete historical package pair"
        ):
            self.inspect(recover=True)

    def test_over_limit_history_does_not_authorize_pruning(self):
        for version in ("1.6.0", "1.5.0", "1.4.0"):
            name = FILE.replace("1.7.0", version)
            self.snapshot["assets"][name] = {}
            self.snapshot["assets"][name + ".sig"] = {}

        result = self.inspect(recover=True)

        self.assertTrue(result["over_limit"])
        self.assertEqual(result["archived_versions"], 4)

    def test_disappearing_journal_blocks_recovery(self):
        self.snapshot["assets"][
            publisher.JOURNAL_NAME
        ] = self.journal["journal_asset"]

        with (
            patch.object(
                publisher, "history_snapshot",
                return_value=self.snapshot,
            ),
            patch.object(
                publisher, "load_pruning_journal",
                return_value=None,
            ),
            patch.object(
                publisher, "execute_pruning_transaction"
            ) as execute,
        ):
            with self.assertRaisesRegex(
                maintenance.RecoveryStopped, "disappeared"
            ):
                maintenance.maintain_package(
                    PACKAGE, 3, before_recovery=allow_fixture_recovery
                )

        execute.assert_not_called()

    def test_replaced_journal_blocks_recovery(self):
        self.snapshot["assets"][
            publisher.JOURNAL_NAME
        ] = {"id": 998}

        with (
            patch.object(
                publisher, "history_snapshot",
                return_value=self.snapshot,
            ),
            patch.object(
                publisher, "load_pruning_journal",
                return_value=self.journal,
            ),
            patch.object(
                publisher, "execute_pruning_transaction"
            ) as execute,
        ):
            with self.assertRaisesRegex(
                maintenance.RecoveryStopped, "journal changed"
            ):
                maintenance.maintain_package(
                    PACKAGE, 3, before_recovery=allow_fixture_recovery
                )

        execute.assert_not_called()

    def test_incomplete_recovery_is_failure(self):
        self.snapshot["assets"][
            publisher.JOURNAL_NAME
        ] = self.journal["journal_asset"]

        with (
            patch.object(
                publisher, "history_snapshot",
                return_value=self.snapshot,
            ),
            patch.object(
                publisher, "require_unchanged_snapshot"
            ),
            patch.object(
                publisher, "load_pruning_journal",
                return_value=self.journal,
            ),
            patch.object(
                publisher, "execute_pruning_transaction",
                return_value={"state": "no_transaction"},
            ),
        ):
            with self.assertRaisesRegex(
                maintenance.RecoveryStopped, "not completed"
            ):
                maintenance.maintain_package(
                    PACKAGE, 3, before_recovery=allow_fixture_recovery
                )

    def test_failure_reported_without_skipping_other_packages(self):
        with (
            patch.object(
                maintenance, "configured_packages",
                return_value={"ghostty": 2, "wezterm": 2},
            ),
            patch.object(
                maintenance, "maintain_package",
                side_effect=[
                    ValueError("fixture failure"),
                    {"package": "wezterm", "state": "clean"},
                ],
            ) as check,
        ):
            result = maintenance.maintain()

        self.assertFalse(result["success"])
        self.assertEqual(check.call_count, 2)
        self.assertEqual(
            [item["state"] for item in result["results"]],
            ["failed", "clean"],
        )

    def test_policy_rejects_arbitrary_release_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            policy = Path(temp) / "retention.json"
            policy.write_text(json.dumps({
                "schema_version": 1,
                "default_previous_versions": 0,
                "previous_versions": {"../arch-repo": 2},
            }))

            with patch.object(maintenance, "POLICY", policy):
                with self.assertRaisesRegex(
                    ValueError, "Invalid historical"
                ):
                    maintenance.configured_packages()

    def test_current_policy_contains_all_history_targets(self):
        packages = maintenance.configured_packages()

        self.assertEqual(len(packages), 30)
        self.assertEqual(packages["moonlight-qt"], 2)
        self.assertEqual(packages["moonlight-qt-debug"], 2)
        self.assertEqual(packages["yazi"], 2)
        self.assertEqual(packages["yazi-debug"], 2)
        self.assertEqual(packages["broot"], 2)
        self.assertEqual(packages["broot-debug"], 2)
        self.assertEqual(packages["thunar"], 2)
        self.assertEqual(packages["thunar-debug"], 2)
        self.assertEqual(packages["mousepad"], 2)
        self.assertEqual(packages["mousepad-debug"], 2)
        self.assertEqual(packages["engrampa"], 2)
        self.assertEqual(packages["engrampa-debug"], 2)
        self.assertEqual(packages[PACKAGE], 3)
        self.assertEqual(packages["wezterm-debug"], 2)


class HistoricalAdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.policy = self.root / maintenance.POLICY_PATH
        self.policy.parent.mkdir(parents=True)
        self.policy.write_text(json.dumps({
            "schema_version": 1, "default_previous_versions": 0,
            "previous_versions": {PACKAGE: 1, "wezterm": 1},
        }))
        self.git("init", "-q")
        self.git("add", maintenance.POLICY_PATH)
        self.git("commit", "-qm", "fixture recovery policy")
        self.revision = self.git("rev-parse", "HEAD")
        self.env = {
            "GH_TOKEN": "offline-fixture", "GH_REPO": live.REPOSITORY,
            "GITHUB_REPOSITORY": live.REPOSITORY, "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": f"{live.REPOSITORY}/.github/workflows/{maintenance.WORKFLOW}@refs/heads/main",
            "GITHUB_JOB": "recover", "HISTORICAL_MAINTENANCE_MODE": "recover",
            "GITHUB_SHA": self.revision, "GITHUB_WORKFLOW_SHA": self.revision,
            "GITHUB_RUN_ID": "25", "GITHUB_RUN_ATTEMPT": "1",
        }
        repo = {"id": REPOSITORY_ID, "full_name": live.REPOSITORY}
        self.job = {
            "id": 26, "name": maintenance.RECOVERY_JOB, "run_id": 25,
            "head_sha": self.revision, "status": "in_progress", "conclusion": None,
        }
        self.responses = {
            REGISTRATION: {"id": 77, "path": ".github/workflows/maintain-package-history.yml"},
            ATTEMPT: {"id": 25, "run_attempt": 1, "workflow_id": 77, "head_sha": self.revision,
                      "head_branch": "main", "event": "workflow_dispatch", "status": "in_progress",
                      "repository": repo, "head_repository": repo},
            JOBS: {"total_count": 1, "jobs": [self.job]},
            BRANCH: {"name": "main", "commit": {"sha": self.revision}},
            ENVIRONMENT: {**copy.deepcopy(ENV), "id": 81},
            f"{ENVIRONMENT}/deployment-branch-policies?per_page=100": BRANCHES,
            APPROVALS: [{"state": "approved", "user": {"login": "T4T3Z0R"},
                         "environments": [{"id": 81, "name": "arch-repo-publish"}]}],
        }
        self.reset_remote()
        self.recovery = RecoveryStore(live.REPOSITORY, REPOSITORY_ID, RECOVERY_ID,
                                      run=lambda *args: self.remote.get(args))
        self.releases_read = []
        self.requests = []
        self.before_api = lambda _: None

    def reset_remote(self):
        self.remote = API(self.root, {
            "repository": {"id": REPOSITORY_ID, "full_name": live.REPOSITORY},
            "release": {RECOVERY_TAG: {"id": RECOVERY_ID, "assets": {}}},
        })

    def git(self, *args):
        return maintenance.git(self.root, "-c", "user.name=Fixture",
                               "-c", "user.email=fixture@example.invalid", *args)

    def api(self, endpoint):
        self.requests.append(endpoint)
        self.before_api(endpoint)
        return copy.deepcopy(self.responses[endpoint])

    def add_history(self, package, release_id, *, pending=True, completed=0, versions=2, retain=1):
        tag = "arch-history-" + package
        versions = {f"{package}-1.{i}.0-1-x86_64.pkg.tar.zst": f"1.{i}.0-1"
                    for i in range(1, versions + 1)}
        assets = {
            name: remote_asset(name.encode(), release_id * 10 + index)
            for index, name in enumerate(
                (name for file in versions for name in (file, file + ".sig")), start=1,
            )
        }
        self.remote.releases[tag] = {"id": release_id, "assets": assets}
        if not pending:
            return []
        files = list(versions)
        kept = list(reversed(files[-retain:]))
        excess = files[:-retain]
        journal = {
            "schema_version": 1, "package": package, "protected": kept[0], "retain": retain,
            "snapshot": {"repository": live.REPOSITORY, "release": tag, "release_id": release_id,
                         "assets": {name: record for name, (record, _) in assets.items()}},
            "versions": versions,
            "keep": [name for file in kept for name in (file, file + ".sig")],
            "delete": [{"name": name, "id": assets[name][0]["id"]}
                       for file in excess for name in (file, file + ".sig")],
        }
        assets[publisher.JOURNAL_NAME] = remote_asset(publisher.encode_pruning_journal(journal), release_id * 10 + 9)
        for target in journal["delete"][:completed]:
            del assets[target["name"]]
        return [["DELETE", tag, name, assets[name][0]["id"]]
                for name in [*(target["name"] for target in journal["delete"][completed:]),
                             publisher.JOURNAL_NAME]]

    def command(self, *args):
        if "/releases/tags/" in args[-1]:
            self.releases_read.append(args[-1].rsplit("/", 1)[1])
        if args[:4] == ("gh", "api", "--method", "DELETE"):
            connection = self.remote.connection("api.github.com", timeout=120)
            connection.request("DELETE", "/" + args[4], body=None, headers={
                "Authorization": "Bearer offline-fixture", "X-GitHub-Api-Version": "2022-11-28",
            })
            with connection.getresponse() as response:
                if response.status != 204:
                    raise subprocess.CalledProcessError(response.status, args)
            return ""
        return self.remote.get(args)

    def download(self, name, record, directory, *, repository):
        self.assertEqual(repository, live.REPOSITORY)
        with (directory / name).open("xb") as stream:
            self.remote.download(["gh", "api", "--method", "GET", "-H", "Accept: application/octet-stream",
                                  f"repos/{repository}/releases/assets/{record['id']}"], stream)

    def assert_rejected(self, error):
        with self.assertRaisesRegex((ValueError, OSError, KeyError), error):
            self.run_maintenance()
        self.assertEqual(self.remote.operations, [])
        self.assertEqual(self.releases_read, [])

    def run_maintenance(self, *, recover=True, cli=False):
        with (
            patch.object(maintenance, "ROOT", self.root),
            patch.object(maintenance, "POLICY", self.policy),
            patch.object(maintenance, "github_api", side_effect=self.api),
            patch.dict(os.environ, self.env, clear=True),
            patch.object(publisher, "current_retention_count",
                         side_effect=lambda package: maintenance.configured_packages()[package]),
            patch.object(publisher, "run", side_effect=self.command),
            patch.object(publisher, "download_asset", side_effect=self.download),
            patch.object(maintenance, "RecoveryStore", return_value=self.recovery),
            patch.object(publisher, "archive_pair") as archive,
            patch.object(publisher, "prune_verified_history") as prune,
            patch.object(publisher, "persist_pruning_journal") as persist,
        ):
            try:
                if cli:
                    with patch.object(sys, "argv", ["maintain-history.py", "--recover"]):
                        return maintenance.main()
                return maintenance.maintain(recover=recover)
            finally:
                archive.assert_not_called()
                prune.assert_not_called()
                persist.assert_not_called()

    def test_recovery_conflict_protects_all_previously_journaled_deletions(self):
        self.add_history(PACKAGE, 300, completed=1)
        self.add_history("wezterm", 301)
        self.remote.releases[RECOVERY_TAG]["assets"]["unexpected.json"] = remote_asset(b"conflict", 999)
        before = copy.deepcopy(self.remote.releases)
        result = self.run_maintenance()
        self.assertFalse(result["success"])
        self.assertEqual([item["package"] for item in result["results"]], [PACKAGE])
        self.assertEqual(self.remote.operations, [])
        self.assertEqual(self.remote.releases, before)

    def test_recovery_conflict_observed_between_historical_deletions_stops_next_delete(self):
        expected = self.add_history(PACKAGE, 300)
        self.remote.config["after-1"] = [["insert", RECOVERY_TAG, "unexpected.json"]]
        result = self.run_maintenance()
        self.assertFalse(result["success"])
        self.assertEqual(self.remote.operations, expected[:1])
        remaining = self.remote.releases[expected[0][1]]["assets"]
        self.assertNotIn(expected[0][2], remaining)
        self.assertIn(expected[1][2], remaining)
        self.assertIn(publisher.JOURNAL_NAME, remaining)

    def test_protected_maintenance_binds_one_idle_inventory_across_journals(self):
        expected = self.add_history(PACKAGE, 300) + self.add_history("wezterm", 301)
        with patch.object(self.recovery, "require_idle", wraps=self.recovery.require_idle) as admit:
            report = self.run_maintenance()
        self.assertTrue(report["success"])
        admit.assert_called_once_with()
        self.assertEqual(self.remote.operations, expected)
        self.assertEqual(self.requests.count(APPROVALS), 1 + len(expected))
        self.assertEqual(sum(count for (tag, _), count in self.remote.got.items() if tag == RECOVERY_TAG), 9)

    def test_recovery_rejects_wrong_runner_context(self):
        for field, value in {
            "GITHUB_REPOSITORY": "T4T3Z0R/other", "GH_REPO": "T4T3Z0R/other",
            "GITHUB_REPOSITORY_ID": "77", "GITHUB_REF": "refs/heads/other",
            "GITHUB_EVENT_NAME": "push", "GITHUB_WORKFLOW_REF": "other",
            "GITHUB_JOB": "inspect", "GITHUB_WORKFLOW_SHA": "a" * 40,
            "GITHUB_RUN_ID": "0", "GITHUB_RUN_ATTEMPT": "2",
            "HISTORICAL_MAINTENANCE_MODE": "inspect",
        }.items():
            with self.subTest(field=field), patch.dict(self.env, {field: value}):
                self.assert_rejected("context|revision mismatch|identity|first attempt|mode")
        with patch.dict(self.env, {"GITHUB_SHA": "a" * 40, "GITHUB_WORKFLOW_SHA": "a" * 40}):
            self.assert_rejected("checkout or workflow revision mismatch")
        self.assertEqual(self.requests, [])

    def test_unprotected_manual_cli_is_rejected_with_a_writer_token(self):
        with patch.dict(self.env, {"GH_TOKEN": "fixture-writer", "GH_REPO": live.REPOSITORY}, clear=True):
            with self.assertRaisesRegex(ValueError, "recovery mode is required"):
                self.run_maintenance(cli=True)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.remote.operations, [])

    def test_recovery_rejects_inconsistent_run_workflow_and_exact_job_evidence(self):
        wrong_job = {**self.job, "name": "Another active job"}
        for endpoint, changes in (
            (REGISTRATION, {"path": ".github/workflows/publish-broot.yml"}),
            (REGISTRATION, {"id": True}),
            (ATTEMPT, {"workflow_id": 78}),
            (ATTEMPT, {"id": 26}),
            (ATTEMPT, {"run_attempt": 2}),
            (ATTEMPT, {"head_sha": "a" * 40}),
            (ATTEMPT, {"head_branch": "other"}),
            (ATTEMPT, {"event": "push"}),
            (ATTEMPT, {"status": "completed"}),
            (ATTEMPT, {"repository": {"id": REPOSITORY_ID, "full_name": "T4T3Z0R/other"}}),
            (ATTEMPT, {"head_repository": {"id": str(REPOSITORY_ID), "full_name": live.REPOSITORY}}),
            (JOBS, {"jobs": [wrong_job]}),
            (JOBS, {"total_count": 2, "jobs": [wrong_job, {**self.job, "id": 27, "status": "queued"}]}),
            (JOBS, {"total_count": 2, "jobs": [self.job, {**self.job, "id": 27}]}),
            (JOBS, {"jobs": [{**self.job, "head_sha": "a" * 40}]}),
            (JOBS, {"jobs": [{**self.job, "run_id": 26}]}),
            (JOBS, {"jobs": [{**self.job, "run_attempt": True}]}),
            (JOBS, {"total_count": 2}),
        ):
            with self.subTest(endpoint=endpoint, changes=changes):
                with patch.dict(self.responses[endpoint], changes):
                    self.assert_rejected("mismatch|Incomplete|active historical|another workflow")

    def test_recovery_rejects_missing_or_unavailable_api_evidence(self):
        for endpoint in (REGISTRATION, ATTEMPT, JOBS, BRANCH, ENVIRONMENT, APPROVALS):
            with self.subTest(endpoint=endpoint):
                with patch.dict(self.responses):
                    del self.responses[endpoint]
                    self.assert_rejected(endpoint.replace("?", r"\?"))

        def unavailable(endpoint):
            if endpoint == APPROVALS:
                raise OSError("approval API unavailable")

        self.before_api = unavailable
        self.assert_rejected("approval API unavailable")

    def test_recovery_rejects_changed_environment_policy_or_approval(self):
        for endpoint, evidence in (
            (ENVIRONMENT, {**self.responses[ENVIRONMENT], "can_admins_bypass": True}),
            (ENVIRONMENT, {**self.responses[ENVIRONMENT], "id": None}),
            (APPROVALS, []),
            (APPROVALS, self.responses[APPROVALS] * 2),
            (APPROVALS, [{**self.responses[APPROVALS][0], "state": "rejected"}]),
            (APPROVALS, [{**self.responses[APPROVALS][0], "user": {"login": "collaborator"}}]),
            (APPROVALS, [{**self.responses[APPROVALS][0],
                          "environments": [{"id": 99, "name": "arch-repo-publish"}]}]),
        ):
            with self.subTest(endpoint=endpoint, evidence=evidence):
                with patch.dict(self.responses, {endpoint: evidence}):
                    self.assert_rejected("bypass|environment identity|owner deployment approval")

    def test_recovery_rejects_main_changes_during_approval_or_before_recovery(self):
        readme = self.root / "README.md"
        policy = json.loads(self.policy.read_text())
        policy["previous_versions"][PACKAGE] = 2
        for path, data in ((readme, "unrelated documentation"), (self.policy, json.dumps(policy))):
            with self.subTest(path=path.name), patch.dict(self.responses):
                path.write_text(data)
                self.git("add", str(path))
                self.git("commit", "-qm", f"change {path.name}")
                later = self.git("rev-parse", "HEAD")
                self.git("checkout", "--detach", "-q", self.revision)
                self.responses[BRANCH] = {"name": "main", "commit": {"sha": later}}
                self.assert_rejected("current main revision")

        def advance_during_review(endpoint):
            if endpoint == APPROVALS:
                self.responses[BRANCH] = {"name": "main", "commit": {"sha": "b" * 40}}

        self.before_api = advance_during_review
        self.assert_rejected("Main changed during historical recovery admission")

    def test_authorized_interrupted_recovery_deletes_only_exact_remaining_ids(self):
        expected = self.add_history(PACKAGE, 300, completed=1)
        self.add_history("wezterm", 301, pending=False, versions=1)
        report = self.run_maintenance()
        self.assertTrue(report["success"])
        self.assertEqual([row["state"] for row in report["results"]], ["recovered", "clean"])
        self.assertEqual(report["results"][0]["deleted_assets"], 1)
        self.assertEqual(self.remote.operations, expected)
        self.assertEqual(self.requests.count(APPROVALS), 3)

    def test_pending_authority_failures_stop_only_recovery(self):
        for change, retain, diagnostic in (
            (("drop", RELEASE, publisher.JOURNAL_NAME), 1, "Pending pruning journal disappeared"),
            (("replace", RELEASE, publisher.JOURNAL_NAME), 1, "Pending pruning journal changed"),
            (("replace-release", RELEASE), 1, "Transaction release identity changed"),
            (None, 2, "Transaction retention policy changed"),
        ):
            for recover in (False, True):
                with self.subTest(change=change, retain=retain, recover=recover):
                    self.reset_remote()
                    self.releases_read.clear()
                    self.requests.clear()
                    self.add_history(PACKAGE, 300, versions=retain + 1, retain=retain)
                    self.add_history("wezterm", 301)
                    if change is not None:
                        self.remote.config[f"snapshot:{RELEASE}:0:2"] = [change]

                    report = self.run_maintenance(recover=recover)

                    self.assertFalse(report["success"])
                    self.assertEqual(report["results"][0]["package"], PACKAGE)
                    self.assertEqual(report["results"][0]["error"], diagnostic)
                    self.assertEqual(self.remote.operations, [])
                    if recover:
                        self.assertEqual([row["state"] for row in report["results"]], ["failed"])
                        self.assertNotIn("arch-history-wezterm", self.releases_read)
                    else:
                        self.assertEqual([row["state"] for row in report["results"]],
                                         ["failed", "pending"])
                        self.assertEqual(report["results"][1]["package"], "wezterm")
                        self.assertEqual(self.requests, [])

    def test_recovery_stops_all_packages_on_admission_loss_at_each_delete(self):
        for completed in (0, 1, 2):
            with self.subTest(completed=completed), patch.dict(self.responses):
                self.reset_remote()
                self.releases_read.clear()
                expected = self.add_history(PACKAGE, 300)
                self.add_history("wezterm", 301)
                self.requests.clear()

                def revoke(endpoint):
                    if endpoint == APPROVALS and self.requests.count(APPROVALS) > 1:
                        if len(self.remote.operations) == completed:
                            self.responses[APPROVALS] = []

                self.before_api = revoke
                report = self.run_maintenance()
                self.assertFalse(report["success"])
                self.assertEqual(len(report["results"]), 1)
                self.assertIn("owner deployment approval", report["results"][0]["error"])
                self.assertEqual(self.remote.operations, expected[:completed])
                self.assertIn(publisher.JOURNAL_NAME, self.remote.releases[RELEASE]["assets"])
                self.assertNotIn("arch-history-wezterm", self.releases_read)

    def test_changed_retention_policy_cannot_continue_recovery(self):
        expected = self.add_history(PACKAGE, 300)
        self.add_history("wezterm", 301)

        def update_after_delete(endpoint):
            if endpoint == APPROVALS and self.remote.operations:
                policy = json.loads(self.policy.read_text())
                policy["previous_versions"][PACKAGE] = 2
                self.policy.write_text(json.dumps(policy))

        self.before_api = update_after_delete
        report = self.run_maintenance()
        self.assertFalse(report["success"])
        self.assertIn("retention policy changed", report["results"][0]["error"])
        self.assertEqual(self.remote.operations, expected[:1])
        self.assertNotIn("arch-history-wezterm", self.releases_read)
        self.assertIn(publisher.JOURNAL_NAME, self.remote.releases[RELEASE]["assets"])

    def test_recovery_rejects_changed_active_job_or_environment_identity(self):
        for endpoint, changes in (
            (JOBS, {"jobs": [{**self.job, "id": 27}]}),
            (ENVIRONMENT, {"id": 82}),
        ):
            with self.subTest(endpoint=endpoint), patch.dict(self.responses):
                self.reset_remote()
                self.requests.clear()
                self.add_history(PACKAGE, 300)
                self.add_history("wezterm", 301)

                def change_identity(requested):
                    if requested == REGISTRATION and self.requests.count(REGISTRATION) == 2:
                        self.responses[endpoint] = {**self.responses[endpoint], **changes}
                        if endpoint == ENVIRONMENT:
                            self.responses[APPROVALS] = [{
                                **self.responses[APPROVALS][0],
                                "environments": [{"id": 82, "name": "arch-repo-publish"}],
                            }]

                self.before_api = change_identity
                report = self.run_maintenance()
                self.assertFalse(report["success"])
                self.assertIn("recovery admission identity changed", report["results"][0]["error"])
                self.assertEqual(self.remote.operations, [])

    def test_ambiguous_deletion_stops_without_retrying_or_processing_another_package(self):
        expected = self.add_history(PACKAGE, 300)
        self.add_history("wezterm", 301)
        self.remote.config["ambiguous"] = 1
        report = self.run_maintenance()
        self.assertFalse(report["success"])
        self.assertEqual(self.remote.operations, expected[:1])
        self.assertNotIn("arch-history-wezterm", self.releases_read)
        self.assertIn(publisher.JOURNAL_NAME, self.remote.releases[RELEASE]["assets"])

    def test_inspection_never_needs_admission_and_recovery_does_not_create_journals(self):
        self.add_history(PACKAGE, 300, pending=False, versions=1)
        self.add_history("wezterm", 301, pending=False, versions=2)
        inspected = self.run_maintenance(recover=False)
        self.assertEqual(self.requests, [])
        recovered = self.run_maintenance()
        self.assertEqual(inspected["results"], recovered["results"])
        self.assertEqual([row["over_limit"] for row in recovered["results"]], [False, True])
        self.assertEqual(self.remote.operations, [])


if __name__ == "__main__":
    unittest.main()
