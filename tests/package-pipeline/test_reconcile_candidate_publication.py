import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

import reconcile_candidate_publication as module

from package_release_contract import (
    SUPPORTED,
    VALIDATION_JOBS,
    TEMPLATE_PACKAGES,
)
from test_merged_selection_validation import fixture
from verify_validation_source import SOURCE_METADATA

REPO = module.REPO
SELECTION = "a" * 40
REVISION = "b" * 40
CURRENT = "c" * 40
CANDIDATE = "d" * 40
FP = "e" * 64


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.issue = {
            "number": 26,
            "state": "open",
            "title": (
                "Package candidate: noctalia-custom @ "
                + CANDIDATE
            ),
            "body": f"<!-- t4t3z0r:candidate-alert:v1 -->\n- Package: `noctalia-custom`\n- Candidate: `{CANDIDATE}`",
            "user": {"login": "github-actions[bot]"},
            "labels": [{"name": "candidate:approved"}],
        }

    def test_approved_candidate(self):
        self.assertEqual(
            module.approved_candidate(self.issue),
            ("noctalia-custom", CANDIDATE),
        )

    def test_closed_candidate_ignored(self):
        self.issue["state"] = "closed"
        self.assertIsNone(
            module.approved_candidate(self.issue)
        )

    def test_other_decisions_ignored(self):
        for label in (
            "candidate:denied",
            "candidate:postponed",
            "candidate:pinned",
        ):
            with self.subTest(label=label):
                self.issue["labels"] = [{"name": label}]
                self.assertIsNone(
                    module.approved_candidate(self.issue)
                )

    def test_conflicting_decisions_rejected(self):
        self.issue["labels"].append(
            {"name": "candidate:denied"}
        )
        with self.assertRaises(ValueError):
            module.approved_candidate(self.issue)

    def test_untrusted_author_ignored(self):
        self.issue["user"]["login"] = "unknown"
        self.assertIsNone(module.approved_candidate(self.issue))

    def test_missing_marker_rejected(self):
        self.issue["body"] = "No evidence"
        with self.assertRaises(ValueError):
            module.approved_candidate(self.issue)

    def test_pull_request_ignored(self):
        self.issue["pull_request"] = {}
        self.assertIsNone(
            module.approved_candidate(self.issue)
        )


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.package = "noctalia-custom"

        self.run = {
            "id": 123,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": REVISION,
            "head_repository": {"full_name": REPO},
        }

        self.config = {
            "status": "approved",
            "source_ref": CANDIDATE,
            "auto_publish": False,
        }

        self.jobs = self.jobs_for(self.package)
        self.exact = None
        self.attempts = None
        self.selection_config = None
        self.ancestry = True

    def jobs_for(self, package):
        steps = [{
            "name": "Upload unsigned candidate and evidence",
            "conclusion": "success",
        }]

        if package in TEMPLATE_PACKAGES:
            steps.append({
                "name": "Verify selected manifest source",
                "conclusion": "success",
            })

        return [
            {
                "name": VALIDATION_JOBS[package],
                "conclusion": "success",
                "steps": steps,
            },
            {
                "name": "Notify signing approval ready",
                "conclusion": "success",
            },
            {
                "name": "Sign and publish approved candidate",
                "conclusion": "success",
            },
        ]

    def test_reconcile_preserves_successful_publication_before_and_after_source_pins(self):
        for package, prior, candidate in (
            ("noctalia-custom", "c" * 40, CANDIDATE),
            ("noctalia-greeter-t4t3z0r", "v1.7.0", "v1.7.1"),
            ("gameshell", "c" * 40, CANDIDATE),
        ):
            for legacy in (True, False):
                with self.subTest(package=package, legacy=legacy):
                    _, before, after, [pr], issue, history = fixture(package, prior, candidate)
                    if legacy:
                        for tree in (before, after):
                            for field in SOURCE_METADATA[package]:
                                del tree["packages"][package][field]
                            tree["packages"][package].pop("version_sequence", None)
                    previous = "8" * 40
                    pr["merge_commit_sha"] = SELECTION
                    trees = {previous: before, SELECTION: after, REVISION: after}
                    routes = {
                        f"repos/{REPO}/pulls/{pr['number']}": pr,
                        f"repos/{REPO}/pulls?state=closed": [pr],
                        f"repos/{REPO}/issues/{issue['number']}/events": history,
                    }
                    git_calls = {("rev-parse", "HEAD"): CURRENT,
                                 ("show", "-s", "--format=%P", SELECTION): f"{previous} {'f' * 40}"}
                    ancestry = {(SELECTION, CURRENT), (SELECTION, REVISION), (REVISION, CURRENT)}
                    with (
                        patch.object(module, "git", side_effect=lambda root, *args: git_calls[args]),
                        patch.object(module, "manifest", side_effect=lambda root, rev: trees[rev]),
                        patch.object(module, "ancestor", side_effect=lambda root, old, new: (old, new) in ancestry),
                        patch.object(module, "issue_history", return_value=[issue]),
                        patch.object(module, "collection", side_effect=lambda api, endpoint: api(endpoint)),
                        patch.object(module, "validation_runs", return_value=[self.run]),
                        patch("evaluate_validation.run_attempt_evidence", return_value=(self.run, self.jobs_for(package))),
                        patch.object(module, "historical_identity", return_value=FP) as fingerprint,
                    ):
                        [result] = module.reconcile(ROOT, routes.__getitem__, CURRENT)
                    self.assertEqual(result["decision"], "close_published")
                    self.assertEqual(result["publication"], {
                        "run_id": 123, "attempt": 1, "revision": REVISION, "fingerprint": FP,
                    })
                    self.assertEqual(fingerprint.call_args_list[0].args, (ROOT, REVISION, package))

    def check(self):
        with (
            patch.object(
                module, "validation_runs",
                return_value=[self.run],
            ),
            patch.object(
                module, "ancestor",
                side_effect=(
                    self.ancestry
                    if isinstance(self.ancestry, list)
                    else None
                ),
                return_value=True,
            ),
            patch.object(
                module, "manifest",
                side_effect=lambda root, revision: {"packages": {self.package: (
                    self.selection_config if revision == SELECTION and self.selection_config else self.config
                )}},
            ),
            patch(
                "evaluate_validation.run_attempt_evidence",
                side_effect=lambda api, repo, run, attempt: (
                    self.attempts[attempt] if self.attempts is not None
                    else (self.exact or copy.deepcopy(self.run), self.jobs)
                ),
            ),
            patch.object(
                module, "historical_identity",
                return_value=FP,
            ) as fingerprint,
        ):
            result = module.publication_evidence(
                ROOT, None, self.package, CANDIDATE,
                SELECTION, CURRENT,
            )

            for call in fingerprint.call_args_list:
                self.assertEqual(call.args[1], REVISION)

            return result

    def test_all_eight_publishers(self):
        for package in SUPPORTED:
            with self.subTest(package=package):
                self.package = package
                self.jobs = self.jobs_for(package)

                result = self.check()

                self.assertEqual(result["run_id"], 123)
                self.assertEqual(
                    result["revision"], REVISION
                )
                self.assertEqual(
                    result["fingerprint"], FP
                )

    def test_unsigned_validation_not_publication(self):
        self.jobs[1]["conclusion"] = "skipped"
        self.jobs[2]["conclusion"] = "skipped"

        self.assertIsNone(self.check())

    def test_independent_notification_failure_does_not_prevent_reconciliation(self):
        self.run["conclusion"] = "failure"
        self.jobs[1]["conclusion"] = "failure"
        self.jobs[0]["steps"].append({"name": "Require exact unsigned candidate artifact identity", "conclusion": "success"})
        self.assertEqual(self.check()["run_id"], 123)
        self.jobs[2]["conclusion"] = "failure"
        self.assertIsNone(self.check())

    def test_failed_publication_not_accepted(self):
        self.jobs[2]["conclusion"] = "failure"

        self.assertIsNone(self.check())

    def test_missing_validation_job_not_accepted(self):
        self.jobs.pop(0)

        self.assertIsNone(self.check())

    def test_missing_source_binding_not_accepted(self):
        self.jobs[0]["steps"].pop()

        self.assertIsNone(self.check())

    def test_wrong_source_not_accepted(self):
        self.config["source_ref"] = "f" * 40

        self.assertIsNone(self.check())

    def test_earlier_publication_survives_failed_rerun(self):
        earlier = copy.deepcopy(self.run)
        self.run.update(run_attempt=2, conclusion="failure")
        self.attempts = {1: (earlier, self.jobs), 2: (self.run, [])}
        self.assertEqual(self.check()["attempt"], 1)

    def test_earlier_publication_survives_active_rerun(self):
        earlier = copy.deepcopy(self.run)
        self.run.update(run_attempt=2, status="in_progress", conclusion=None)
        self.attempts = {1: (earlier, self.jobs)}
        self.assertEqual(self.check()["attempt"], 1)

    def test_attempts_cannot_supply_each_others_missing_jobs(self):
        earlier = copy.deepcopy(self.run)
        self.run.update(run_attempt=2, conclusion="failure")
        self.attempts = {1: (earlier, self.jobs[:1]), 2: (self.run, self.jobs[1:])}
        self.assertIsNone(self.check())

    def test_earlier_unsigned_run_cannot_close_issue(self):
        earlier = copy.deepcopy(self.run)
        self.run.update(run_attempt=2, conclusion="failure")
        for job in self.jobs[1:]:
            job["conclusion"] = "skipped"
        self.attempts = {1: (earlier, self.jobs), 2: (self.run, [])}
        self.assertIsNone(self.check())

    def test_earlier_attempt_must_match_trusted_branch_and_source(self):
        earlier = copy.deepcopy(self.run)
        self.run.update(run_attempt=2, conclusion="failure")
        self.attempts = {1: (earlier, self.jobs), 2: (self.run, [])}
        for key, value in (("head_branch", "other"), ("head_sha", "f" * 40)):
            with self.subTest(key=key):
                original = earlier[key]
                earlier[key] = value
                with self.assertRaises(ValueError):
                    self.check()
                earlier[key] = original

    def test_publication_must_keep_approved_immutable_source_pins(self):
        self.package = "noctalia-greeter-t4t3z0r"
        self.jobs = self.jobs_for(self.package)
        self.selection_config = self.config | {"source_tag_object": "1" * 40, "source_commit": "2" * 40}
        self.config = self.selection_config | {"source_commit": "3" * 40}
        self.assertIsNone(self.check())

    def test_publication_must_keep_approved_noctalia_version_sequence(self):
        self.package = "noctalia-custom"
        self.jobs = self.jobs_for(self.package)
        self.selection_config = self.config | {"version_sequence": 100_000_000}
        self.config = self.selection_config | {"version_sequence": 100_000_001}
        self.assertIsNone(self.check())

    def test_failed_run_not_accepted(self):
        self.run["conclusion"] = "failure"

        self.assertIsNone(self.check())

    def test_active_run_not_accepted(self):
        self.run["status"] = "in_progress"

        self.assertIsNone(self.check())

    def test_non_main_run_not_accepted(self):
        self.run["head_branch"] = "feature/test"

        self.assertIsNone(self.check())

    def test_wrong_repository_rejected(self):
        self.run["head_repository"]["full_name"] = (
            "other/packages"
        )

        with self.assertRaises(ValueError):
            self.check()

    def test_pre_selection_run_ignored(self):
        self.ancestry = [False]

        self.assertIsNone(self.check())

    def test_nonproduction_revision_rejected(self):
        self.ancestry = [True, False]

        with self.assertRaises(ValueError):
            self.check()

    def test_changed_attempt_metadata_rejected(self):
        self.exact = copy.deepcopy(self.run)
        self.exact["head_sha"] = "f" * 40

        with self.assertRaises(ValueError):
            self.check()


    def test_same_family_census_reused_only_within_one_plan(self):
        first = fixture("ghostty", "v1.4.0", "v1.5.0")
        second = fixture("ghostty", "v1.5.0", "v1.6.0")

        _, before1, after1, [pr1], issue1, history1 = first
        _, before2, after2, [pr2], issue2, history2 = second

        issue2["number"] = 43
        pr2.update(id=23, number=124, body="Review issue: #43")

        previous1, previous2 = "1" * 40, "2" * 40
        selection1, selection2 = "3" * 40, "4" * 40

        pr1["merge_commit_sha"] = selection1
        pr2["merge_commit_sha"] = selection2

        trees = {
            previous1: before1,
            previous2: before2,
            selection1: after1,
            selection2: after2,
        }

        routes = {
            f"repos/{REPO}/pulls?state=closed": [pr1, pr2],
            f"repos/{REPO}/pulls/123": pr1,
            f"repos/{REPO}/pulls/124": pr2,
            f"repos/{REPO}/issues/42/events": history1,
            f"repos/{REPO}/issues/43/events": history2,
        }

        git_calls = {
            ("rev-parse", "HEAD"): CURRENT,
            ("show", "-s", "--format=%P", selection1):
                f"{previous1} {'f' * 40}",
            ("show", "-s", "--format=%P", selection2):
                f"{previous2} {'f' * 40}",
        }

        with (
            patch.object(module, "git",
                         side_effect=lambda root, *args: git_calls[args]),
            patch.object(module, "manifest",
                         side_effect=lambda root, rev: trees[rev]),
            patch.object(module, "ancestor", return_value=True),
            patch.object(module, "issue_history",
                         return_value=[issue1, issue2]) as census,
            patch.object(module, "collection",
                         side_effect=lambda api, endpoint: api(endpoint)),
            patch.object(module, "validation_runs",
                         return_value=[]) as runs,
        ):
            results = module.reconcile(ROOT, routes.__getitem__, CURRENT)
            self.assertEqual(len(results), 2)
            self.assertTrue(all(
                item["decision"] == "awaiting_publication"
                for item in results
            ))
            self.assertEqual(census.call_count, 1)
            self.assertEqual(runs.call_count, 1)

            # Each scoped recheck must retrieve fresh run history.
            for _ in range(2):
                scoped = module.reconcile(
                    ROOT, routes.__getitem__, CURRENT, issue=issue1,
                )
                self.assertEqual(scoped, [results[0]])

            self.assertEqual(census.call_count, 1)
            self.assertEqual(runs.call_count, 3)


if __name__ == "__main__":
    unittest.main()
