"""Exercise the production gate with real Git/transport and offline API evidence."""

import copy
import hashlib
import importlib.util
import io
import json
import os
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from publication_fixture import CONFIG, RESULTS, asset, setup_api
from test_signing_workflow_policy import AUTHORIZER, SIGNER, PUBLISHER
from test_workflow_credentials import PUBLISHERS, PUBLICATION_PERMISSIONS, load_workflow
from test_release_approval_policy import ENV, BRANCHES
import live_publication as live
from package_release_contract import CONTRACTS, PUBLISHER_JOBS
from package_transport import prepare
from release_approval_policy import ENVIRONMENT

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "scripts/package-pipeline"
WORKFLOWS = ROOT / ".github/workflows"
spec = importlib.util.spec_from_file_location(
    "protected_release", PIPELINE / "authorize-protected-release.py"
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

FAMILY = "broot"
WORKFLOW = ".github/workflows/publish-broot.yml"
SOURCE = "v1.63.0"
OLD = "v1.62.0"
SOURCE_PR = 21
ISSUE = 20
RUN = 25
WORKFLOW_ID = 77
ENV_ID = 81
RUN_API = f"{gate.REPO}/actions/runs/{RUN}"
ATTEMPT = f"{RUN_API}/attempts/1"
ISSUE_API = f"{gate.REPO}/issues/{ISSUE}"
BASE_ENV = f"{gate.REPO}/environments/arch-repo-publish"
EXPLICIT_PATH = f".github/release-acceptance/{FAMILY}.json"


class ProtectedReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.root = self.work / "checkout"
        self.root.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Package fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.config = {
            "status": "approved", "auto_publish": False,
            "source_ref": OLD, "upstream": "Canop/broot",
            "release_policy": "stable-git-tag", "recipe": "arch/broot/PKGBUILD",
        }
        self.write_selection(OLD)
        self.write(gate.RETENTION, {"schema_version": 1, "default_previous_versions": 0,
                                    "previous_versions": {FAMILY: 2}})
        self.write(gate.SIGNING_KEY, "public key fixture")
        self.write(self.config["recipe"], "recipe fixture v1")
        self.write(WORKFLOW, "workflow fixture")
        self.write("scripts/package-pipeline/policy.py", "# policy fixture")
        self.commit("initial registry")
        self.write_selection(SOURCE)
        self.write(self.config["recipe"], "recipe fixture v2")
        self.selection = self.commit("select reviewed source")

        self.repo = {"id": gate.REPOSITORY_ID, "full_name": gate.REPOSITORY}
        self.issue = {
            "id": 120, "number": ISSUE, "state": "closed",
            "title": f"Package candidate: {FAMILY} @ {SOURCE}",
            "body": f"- Package: `{FAMILY}`\n- Selected: `{OLD}`\n- Candidate: `{SOURCE}`\n",
            "user": {"login": "github-actions[bot]"},
            "labels": [{"name": "candidate:approved"}],
        }
        self.issues = [self.issue]
        self.issue_events = [{
            "id": 40, "event": "labeled", "label": {"name": "candidate:approved"},
            "actor": {"login": gate.REPOSITORY.split("/")[0]},
            "created_at": "2026-11-01T00:00:00Z",
        }]
        self.merges = {}
        self.record_merge(self.selection, SOURCE_PR, f"Review issue: #{ISSUE}")
        self.protections = {**copy.deepcopy(ENV), "id": ENV_ID}
        self.reviews = [{
            "state": "approved", "user": {"login": "T4T3Z0R"},
            "environments": [{"id": ENV_ID, "name": "arch-repo-publish"}],
        }]
        self.staged, self.direct, self.package, transport, self.artifacts = self.build_transport(
            self.root / "package-output", "1.63.0-1", RUN,
        )
        self.env = {
            "GITHUB_REPOSITORY": gate.REPOSITORY, "GH_REPO": gate.REPOSITORY,
            "GITHUB_REPOSITORY_ID": str(gate.REPOSITORY_ID),
            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": f"{gate.REPOSITORY}/{WORKFLOW}@refs/heads/main",
            "GITHUB_JOB": "publish", "RELEASE_TAG": "arch-repo",
            "GITHUB_RUN_ATTEMPT": "1", "TRANSPORT_ATTEMPT": "1",
            "PACKAGE_NAME": FAMILY, "SIGNING_SUBKEY": "A" * 40, **transport,
        }
        self.set_run(self.selection)

    def build_transport(self, staged, version, run):
        staged.mkdir(parents=True)
        filename = self.candidate_metadata(version)["filename"]
        payload = staged / filename
        payload.write_bytes(b"fixture unsigned package")
        sum_path = self.work / f"evidence-{run}"
        sum_path.mkdir()
        value = hashlib.sha256(payload.read_bytes()).hexdigest()
        (sum_path / "package-SHA256SUMS").write_text(f"{value}  {filename}\n")
        (sum_path / "package-names.txt").write_text(f"{filename}\n")
        direct = self.work / f"direct-{run}"
        receipt = prepare(
            staged, sum_path, direct, family=FAMILY, version=version, run=str(run), attempt="1",
        )
        names = [receipt["manifest"]["files"][0]["transport"],
                 f"{gate.transport_prefix(FAMILY, str(run), '1')}-manifest.json"]
        ids = (101, 102) if run == RUN else (103, 104)
        artifacts = {
            str(i): {"id": i, "name": name, "expired": False,
                     "digest": f"sha256:{digest}"}
            for i, name, digest in zip(ids, names, (value, receipt["sha256"]), strict=True)
        }
        transport = {
            "GITHUB_RUN_ID": str(run), "TRANSPORT_VERSION": version, "PACKAGE_FILE": filename,
            "TRANSPORT_DIGEST": receipt["sha256"], "TRANSPORT_IDS": ",".join(artifacts),
        }
        return staged, direct, filename, transport, artifacts

    def git(self, *args):
        return gate.git(self.root, *args)

    def write(self, path, value):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(value if isinstance(value, str) else json.dumps(value))

    def commit(self, message):
        self.git("add", "--all", "--", ".", ":(exclude)package-output", ":(exclude)repo-output")
        self.git("commit", "-qm", message)
        self.current = self.git("rev-parse", "HEAD")
        return self.current

    def write_selection(self, value):
        self.write(gate.MANIFEST, {
            "schema_version": 1, "packages": {FAMILY: {**self.config, "source_ref": value}}
        })

    def record_merge(self, revision, number, body=""):
        self.merges[revision] = {
            "id": 400 + number, "number": number, "merge_commit_sha": revision,
            "base": {"ref": "main", "repo": self.repo},
            "merged_by": {"login": "T4T3Z0R"}, "body": body,
            "merged_at": "2026-11-02T00:00:00Z",
        }

    def set_run(self, revision):
        run_id = int(self.env["GITHUB_RUN_ID"])
        self.env.update(GITHUB_SHA=revision, GITHUB_WORKFLOW_SHA=revision)
        self.run_record = {
            "id": run_id, "workflow_id": WORKFLOW_ID, "run_attempt": 1,
            "head_sha": revision, "head_branch": "main", "event": "workflow_dispatch",
            "status": "in_progress", "repository": self.repo, "head_repository": self.repo,
        }
        common = {"run_id": run_id, "head_sha": revision, "run_attempt": 1}
        job_id = 11 + 2 * (run_id - RUN)
        self.jobs = [
            dict(common, id=job_id, name=gate.VALIDATION_JOBS[FAMILY],
                 status="completed", conclusion="success"),
            dict(common, id=job_id + 1, name="Sign and publish approved Broot package(s)",
                 status="in_progress", conclusion=None),
        ]
        for artifact in self.artifacts.values():
            artifact["workflow_run"] = {
                "id": run_id, "repository_id": gate.REPOSITORY_ID,
                "head_repository_id": gate.REPOSITORY_ID,
                "head_sha": revision, "head_branch": "main",
            }

    def api(self, endpoint):
        run = f"{gate.REPO}/actions/runs/{self.env['GITHUB_RUN_ID']}"
        attempt = f"{run}/attempts/1"
        issue = f"{gate.REPO}/issues/{self.issue['number']}"
        if endpoint == f"{gate.REPO}/branches/main":
            value = {"name": "main", "commit": {"sha": self.current}}
        elif endpoint == f"{gate.REPO}/actions/workflows/publish-broot.yml":
            value = {"path": WORKFLOW, "id": WORKFLOW_ID}
        elif endpoint == attempt:
            value = self.run_record
        elif endpoint == f"{attempt}/jobs?per_page=100&page=1":
            value = {"total_count": len(self.jobs), "jobs": self.jobs}
        elif endpoint.startswith(f"{gate.REPO}/actions/artifacts/"):
            value = self.artifacts[endpoint.rsplit("/", 1)[1]]
        elif endpoint.startswith(f"{gate.REPO}/issues?state=all&"):
            value = self.issues
        elif endpoint == issue:
            value = self.issue
        elif endpoint == f"{issue}/events?per_page=100&page=1":
            value = self.issue_events
        elif endpoint.startswith(f"{gate.REPO}/commits/"):
            revision = endpoint.split("/")[-2]
            value = [self.merges[revision]] if revision in self.merges else []
        elif endpoint.startswith(f"{gate.REPO}/pulls/"):
            number = int(endpoint.rsplit("/", 1)[1])
            value = next(pr for pr in self.merges.values() if pr["number"] == number)
        elif endpoint == BASE_ENV:
            value = self.protections
        elif endpoint == f"{BASE_ENV}/deployment-branch-policies?per_page=100":
            value = BRANCHES
        elif endpoint == f"{run}/approvals":
            value = self.reviews
        else:
            raise AssertionError(f"Unexpected endpoint: {endpoint}")
        return copy.deepcopy(value)

    def authorize(self, api=None, staged=None):
        # Simulate the runner remaining on the triggering checkout.
        self.git("checkout", "--detach", "-q", self.env["GITHUB_SHA"])
        try:
            return gate.authorize(self.root, api or self.api, self.env, self.direct,
                                  staged or self.staged, sync=lambda *_: None)
        finally:
            self.git("checkout", "--detach", "-q", self.current)

    def explicit(self, number=None, **overrides):
        record = {
            "schema": 2, "source_ref": SOURCE, "source_revision": self.selection,
            "fingerprint": gate.fingerprint(self.root, self.current, FAMILY),
            "policy_fingerprint": gate.policy_fingerprint(self.root, self.current, FAMILY),
            "candidate_issue": number,
            "approval_event": self.issue_events[-1]["id"] if number else None,
            **overrides,
        }
        self.write(EXPLICIT_PATH, record)
        revision = self.commit("explicit release acceptance")
        self.record_merge(revision, 30 + len(self.merges))
        self.merges[revision]["merged_at"] = "2026-11-10T00:00:00Z"
        return revision

    def rebuild(self):
        self.write(self.config["recipe"], "recipe-only rebuild")
        self.set_run(self.commit("recipe-only rebuild"))

    def test_current_candidate_with_no_dispatch_authority_inputs(self):
        result = self.authorize()
        self.assertEqual(result["acceptance"]["mode"], "source-selection")
        self.assertEqual(result["source"], SOURCE)
        self.assertEqual(result["artifacts"], ["101", "102"])
        self.assertEqual(result["acceptance"]["approval_event"], 40)

    def test_first_publication_can_use_explicit_acceptance_with_valid_historical_link(self):
        def eligibility(auth, predecessor):
            return live.eligible(
                FAMILY, predecessor, {FAMILY: self.candidate_metadata()},
                explicit=auth["acceptance"]["mode"] == "explicit",
                compare=lambda left, right: int(left != right),
            )

        historical = self.authorize()
        self.assertEqual(historical["acceptance"]["mode"], "source-selection")
        with self.assertRaisesRegex(ValueError, "First publication.*requires explicit"):
            eligibility(historical, {})
        self.explicit(ISSUE)
        explicit = self.authorize()
        self.assertEqual(explicit["acceptance"]["mode"], "explicit")
        self.assertEqual(eligibility(explicit, {}), {})

        (self.root / EXPLICIT_PATH).unlink()
        self.commit("withdraw the explicit authorization")
        replacement = self.authorize()
        self.assertEqual(replacement["acceptance"], historical["acceptance"])
        self.assertNotEqual(live.binding(explicit), live.binding(replacement))
        with self.assertRaisesRegex(ValueError, "First publication.*requires explicit"):
            eligibility(replacement, {})
        predecessor = self.candidate_metadata(version="1.62.0-1")
        self.assertEqual(eligibility(replacement, {FAMILY: predecessor}), {FAMILY: predecessor})

    def candidate_metadata(self, version="1.63.0-1"):
        return {"name": FAMILY, "version": version, "architecture": "x86_64",
                "filename": f"{FAMILY}-{version}-x86_64.pkg.tar.zst"}

    def test_present_explicit_record_blocks_historical_fallback_on_invalid_evidence(self):
        self.assertEqual(self.authorize()["acceptance"]["mode"], "source-selection")
        for overrides, diagnostic in (
            ({"fingerprint": "0" * 64}, "superseded"),
            ({"approval_event": 39}, "superseded"),
            ({"candidate_issue": 99}, "inconsistent with the current candidate issue"),
            ({"approval_event": True}, "Malformed explicit"),
        ):
            with self.subTest(overrides=overrides):
                self.explicit(ISSUE, **overrides)
                with self.assertRaisesRegex(ValueError, diagnostic):
                    self.authorize()
        for contents in ("null", "{"):
            with self.subTest(contents=contents):
                self.write(EXPLICIT_PATH, contents)
                self.commit("malformed acceptance")
                with self.assertRaisesRegex(ValueError, "Malformed explicit"):
                    self.authorize()
        revision = self.explicit(ISSUE)
        self.merges[revision]["merged_by"]["login"] = "other"
        with self.assertRaisesRegex(ValueError, "must be merged by owner"):
            self.authorize()

    def revoke(self):
        self.issue_events.append({
            **self.issue_events[0], "id": 41, "event": "unlabeled",
            "created_at": "2026-11-03T00:00:00Z",
        })
        self.issue["labels"] = []

    def reapprove(self):
        self.issue_events.append({
            **self.issue_events[0], "id": 42,
            "created_at": "2026-11-04T00:00:00Z",
        })
        self.issue["labels"] = [{"name": "candidate:approved"}]

    def test_reapproval_requires_new_explicit_review_and_keeps_controller_strict(self):
        self.authorize()
        self.revoke()
        with self.assertRaises(ValueError):
            self.authorize()
        self.reapprove()
        with self.assertRaisesRegex(ValueError, "Missing explicit"):
            self.authorize()
        from merged_selection_validation import verify_selection
        with self.assertRaisesRegex(ValueError, "applied after the PR was merged"):
            verify_selection(self.merges[self.selection], self.issue, self.issue_events,
                             self.selection, FAMILY, OLD, SOURCE)
        self.explicit(ISSUE)
        self.assertEqual(self.authorize()["acceptance"]["approval_event"], 42)
        (self.root / EXPLICIT_PATH).unlink()
        self.commit("withdraw authority for the renewed approval generation")
        with self.assertRaisesRegex(ValueError, "Missing explicit"):
            self.authorize()

    def test_old_explicit_acceptance_stays_revoked_after_owner_reapproval(self):
        self.rebuild()
        old = self.explicit(ISSUE)
        self.assertEqual(self.authorize()["acceptance"]["approval_event"], 40)
        self.revoke()
        with self.assertRaises(ValueError):
            self.authorize()
        self.reapprove()
        with self.assertRaisesRegex(ValueError, "superseded or inconsistent"):
            self.authorize()
        new = self.explicit(ISSUE)
        self.assertNotEqual(new, old)
        self.assertEqual(self.authorize()["acceptance"]["approval_event"], 42)
        self.merges[new]["merged_at"] = "2026-11-03T12:00:00Z"
        with self.assertRaisesRegex(ValueError, "predates"):
            self.authorize()

    def test_explicit_record_cannot_supply_missing_original_linked_approval(self):
        self.revoke()
        self.reapprove()
        self.issue_events.pop(0)
        self.explicit(ISSUE)
        with self.assertRaisesRegex(ValueError, "No approval label history"):
            self.authorize()

    def test_renewal_in_the_same_second_as_original_merge_requires_explicit_review(self):
        self.revoke()
        self.reapprove()
        for event in self.issue_events[-2:]:
            event["created_at"] = self.merges[self.selection]["merged_at"]
        with self.assertRaisesRegex(ValueError, "Missing explicit"):
            self.authorize()
        self.explicit(ISSUE)
        self.assertEqual(self.authorize()["acceptance"]["approval_event"], 42)

    def test_describe_reads_current_generation_and_uses_explicit_nulls(self):
        self.revoke()
        self.reapprove()
        record = gate.describe(self.root, self.api, FAMILY)
        self.assertEqual((record["schema"], record["candidate_issue"], record["approval_event"]),
                         (2, ISSUE, 42))
        self.issues.clear()
        legacy = gate.describe(self.root, self.api, FAMILY)
        self.assertIsNone(legacy["candidate_issue"])
        self.assertIsNone(legacy["approval_event"])

    def test_explicit_record_schema_and_generation_types_are_exact(self):
        self.rebuild()
        for overrides in ({"schema": 1}, {"approval_event": True},
                          {"approval_event": "40"}, {"approval_event": None},
                          {"candidate_issue": "20"}, {"extra": 1}):
            with self.subTest(overrides=overrides):
                self.explicit(ISSUE, **overrides)
                with self.assertRaisesRegex(ValueError, "Malformed explicit"):
                    self.authorize()

    def test_superseded_source_during_protected_wait(self):
        self.authorize()
        self.write_selection("v1.64.0")
        self.commit("new selection")
        with self.assertRaisesRegex(ValueError, "source was superseded"):
            self.authorize()

    def test_reversed_producer_completion_preserves_the_newer_selection(self):
        source = "v1.64.0"
        newer_run = RUN + 1
        old_started = self.run_record["created_at"] = "2026-11-03T00:00:00Z"
        old_completed = self.jobs[0]["completed_at"] = "2026-11-03T00:20:00Z"
        self.write_selection(source)
        self.write(self.config["recipe"], "recipe fixture v3")
        revision = self.commit("select newer reviewed candidate")
        issue_number = ISSUE + 2
        newer_issue = {
            **self.issue, "id": 130, "number": issue_number,
            "title": f"Package candidate: {FAMILY} @ {source}",
            "body": f"- Package: `{FAMILY}`\n- Selected: `{SOURCE}`\n- Candidate: `{source}`\n",
        }
        newer_events = [{**self.issue_events[0], "id": 50}]
        self.record_merge(revision, issue_number + 1, f"Review issue: #{issue_number}")
        self.merges[revision]["merged_at"] = "2026-11-03T00:05:00Z"
        staged, direct, _, transport, artifacts = self.build_transport(
            self.work / "newer" / "package-output", "1.64.0-1", newer_run,
        )
        with (
            patch.dict(self.env, transport),
            patch.object(self, "staged", staged), patch.object(self, "direct", direct),
            patch.object(self, "artifacts", artifacts),
            patch.object(self, "run_record"), patch.object(self, "jobs"),
            patch.object(self, "issues", [self.issue, newer_issue]),
            patch.object(self, "issue", newer_issue),
            patch.object(self, "issue_events", newer_events),
        ):
            self.set_run(revision)
            self.run_record["created_at"] = "2026-11-03T00:10:00Z"
            self.jobs[0]["completed_at"] = "2026-11-03T00:15:00Z"
            self.assertLess(old_started, self.run_record["created_at"])
            self.assertLess(self.jobs[0]["completed_at"], old_completed)
            authorized = self.authorize()
        self.assertEqual((authorized["run"], authorized["source"], authorized["artifacts"]),
                         (newer_run, source, ["103", "104"]))
        self.assertEqual(authorized["acceptance"]["issue"], issue_number)
        with self.assertRaisesRegex(ValueError, "Built source was superseded"):
            self.authorize()

    def test_reselecting_the_same_source_invalidates_the_older_generation(self):
        self.write_selection("v1.64.0")
        self.commit("new selection")
        self.write_selection(SOURCE)
        self.commit("reselect older source")
        with self.assertRaisesRegex(ValueError, "superseded selection"):
            self.authorize()

    def test_relevant_fingerprint_changes(self):
        cases = (
            (self.config["recipe"], "new recipe"),
            ("scripts/package-pipeline/policy.py", "# new shared policy"),
            (WORKFLOW, "new workflow policy"),
            (gate.SIGNING_KEY, "changed verification key"),
            (gate.RETENTION, {"schema_version": 1, "default_previous_versions": 3,
                              "previous_versions": {}}),
        )
        for path, content in cases:
            with self.subTest(path=path):
                self.write(path, content)
                self.commit("change applicable inputs")
                with self.assertRaisesRegex(ValueError, "fingerprint changed"):
                    self.authorize()
                self.git("checkout", "--detach", "-q", self.selection)
                self.current = self.selection

    def test_unrelated_changes_preserve_current_acceptance(self):
        self.write("README.md", "unrelated change")
        self.write(gate.RETENTION, {"schema_version": 1, "default_previous_versions": 0,
                                   "previous_versions": {FAMILY: 2, "thunar": 1}})
        later = self.commit("unrelated documentation and retention")
        result = self.authorize()
        self.assertEqual((result["main"], result["revision"]), (later, self.selection))

    def test_main_moving_during_review_rechecks_current_selection(self):
        self.write("README.md", "unrelated change")
        later = self.commit("unrelated documentation")
        revisions = iter((self.selection, later, later, later))

        def moving_main(endpoint):
            if endpoint == f"{gate.REPO}/branches/main":
                return {"name": "main", "commit": {"sha": next(revisions)}}
            return self.api(endpoint)

        self.assertEqual(self.authorize(api=moving_main)["main"], later)
        self.assertIsNone(next(revisions, None))

    def test_revoked_approval_cannot_reach_mutation_after_signing_check(self):
        self.authorize()
        output = self.root / "repo-output"
        output.mkdir()
        (output / self.package).write_bytes((self.staged / self.package).read_bytes())
        self.issue_events.append({
            **self.issue_events[0], "id": 41, "event": "unlabeled",
            "created_at": "2026-11-03T00:00:00Z",
        })
        with self.assertRaisesRegex(ValueError, "Latest approval"):
            self.authorize(staged=output)

    def test_unauthorized_candidate_approval_actor(self):
        self.issue_events[0]["actor"]["login"] = "collaborator"
        with self.assertRaisesRegex(ValueError, "applied by owner"):
            self.authorize()

    def test_missing_candidate_with_linked_source_merge(self):
        self.issues.clear()
        self.explicit()
        with self.assertRaisesRegex(ValueError, "Unrelated review issue"):
            self.authorize()

    def test_renamed_or_modified_issue_cannot_be_treated_as_legacy(self):
        self.merges.clear()
        self.explicit()
        for changes, message in (
            ({"title": "Renamed"}, "describes another candidate"),
            ({"body": "Modified"}, "source evidence mismatch"),
        ):
            with self.subTest(changes=changes), patch.dict(self.issue, changes):
                with self.assertRaisesRegex(ValueError, message):
                    self.authorize()
        body = self.issue.pop("body")
        with self.assertRaisesRegex(ValueError, "Incomplete issue inventory"):
            self.authorize()
        self.issue["body"] = body

    def test_malformed_link_cannot_be_treated_as_an_unlinked_selection(self):
        self.explicit(ISSUE)
        self.merges[self.selection]["body"] = "Review issue: invalid"
        with self.assertRaisesRegex(ValueError, "exactly one review-issue"):
            self.authorize()

    def test_ambiguous_and_inconsistent_candidate_inventory(self):
        self.issues.append({**self.issue, "id": 999, "number": 99})
        with self.assertRaisesRegex(ValueError, "Ambiguous candidate"):
            self.authorize()
        self.issues.pop()
        self.issues[0] = {**self.issue, "body": "different body"}
        with self.assertRaisesRegex(ValueError, "changed during review"):
            self.authorize()

    def test_api_failure_and_incomplete_job_evidence(self):
        def unavailable(endpoint):
            if endpoint == f"{RUN_API}/approvals":
                raise OSError("API unavailable")
            return self.api(endpoint)

        with self.assertRaisesRegex(OSError, "API unavailable"):
            self.authorize(api=unavailable)
        self.jobs.pop()
        with self.assertRaisesRegex(ValueError, "active protected job"):
            self.authorize()

    def test_active_publisher_requires_exact_job_name(self):
        publisher = self.jobs[1]
        with patch.dict(publisher, name=publisher["name"] + " (alternate)"):
            with self.assertRaisesRegex(ValueError, "active protected job: publisher"):
                self.authorize()

        self.assertEqual(self.authorize()["artifacts"], ["101", "102"])

    def test_duplicate_exact_publisher_jobs_are_rejected(self):
        publisher = self.jobs[1]
        self.jobs.append({**publisher, "id": publisher["id"] + 1})

        with self.assertRaisesRegex(ValueError, "active protected job: publisher"):
            self.authorize()

    def test_incomplete_or_conflicting_admission_fails_closed(self):
        for reviews in ([], [{"environments": [{}]}],
                        [{**self.reviews[0], "state": "rejected"}],
                        [{**self.reviews[0], "user": {"login": "collaborator"}}],
                        self.reviews * 2):
            with self.subTest(reviews=reviews), patch.object(self, "reviews", reviews):
                with self.assertRaises(ValueError):
                    self.authorize()

    def test_wrong_repository_workflow_run_and_attempt(self):
        for changes in (
            {"head_repository": {**self.repo, "id": 9}},
            {"repository": {**self.repo, "full_name": "T4T3Z0R/other"}},
            {"workflow_id": 100}, {"id": 99}, {"run_attempt": 2},
        ):
            with self.subTest(changes=changes), patch.dict(self.run_record, changes):
                with self.assertRaises(ValueError):
                    self.authorize()
        for changes in ({"GITHUB_RUN_ATTEMPT": "2"}, {"TRANSPORT_ATTEMPT": "2"},
                        {"TRANSPORT_ATTEMPT": "2", "GITHUB_RUN_ATTEMPT": "2"}):
            with self.subTest(changes=changes), patch.dict(self.env, changes):
                with self.assertRaisesRegex(ValueError, "first attempt"):
                    self.authorize()

    def test_wrong_artifact_or_candidate_bytes(self):
        with patch.dict(self.env, {"TRANSPORT_IDS": "102,101"}):
            with self.assertRaisesRegex(ValueError, "Artifact identity or digest mismatch"):
                self.authorize()
        with patch.dict(self.env, {"TRANSPORT_VERSION": "1.64.0-1"}):
            with self.assertRaises(ValueError):
                self.authorize()
        (self.staged / self.package).write_bytes(b"altered unsigned package")
        with self.assertRaisesRegex(ValueError, "Package size mismatch|Package checksum mismatch"):
            self.authorize()

    def test_mutation_checks_assembled_candidate_bytes(self):
        output = self.root / "repo-output"
        output.mkdir()
        package = output / self.package
        package.write_bytes((self.staged / self.package).read_bytes())
        (output / f"{self.package}.sig").write_bytes(b"signature fixture")
        self.assertEqual(self.authorize(staged=output)["operation"], "ordinary")
        package.write_bytes(b"x" * package.stat().st_size)
        with self.assertRaisesRegex(ValueError, "Package checksum mismatch"):
            self.authorize(staged=output)

    def test_explicit_legacy_acceptance_and_missing_migration(self):
        self.issues.clear()
        self.merges.clear()
        with self.assertRaisesRegex(ValueError, "Missing explicit"):
            self.authorize()
        revision = self.explicit()
        authorized = self.authorize()
        self.assertEqual(authorized["workflow_id"], self.run_record["workflow_id"])
        publisher, = [job for job in self.jobs if job["name"] == gate.PUBLISHER_JOBS[FAMILY]]
        self.assertEqual(authorized["job_id"], publisher["id"])
        self.assertEqual(authorized["acceptance"], {
            "mode": "explicit", "issue": None, "approval_event": None, "merge": revision,
        })

    def test_explicit_recipe_rebuild_needs_exact_owner_approval(self):
        self.rebuild()
        with self.assertRaisesRegex(ValueError, "Missing explicit"):
            self.authorize()
        revision = self.explicit(ISSUE)
        self.assertEqual(self.authorize()["acceptance"]["mode"], "explicit")
        self.merges[revision]["merged_by"]["login"] = "collaborator"
        with self.assertRaisesRegex(ValueError, "merged by owner"):
            self.authorize()

    def test_explicit_acceptance_cannot_override_candidate_denial(self):
        self.rebuild()
        self.explicit(ISSUE)
        self.issue["labels"] = [{"name": "candidate:denied"}]
        with self.assertRaisesRegex(ValueError, "issue is not approved"):
            self.authorize()

    def test_removing_denial_does_not_reinstate_old_approval(self):
        self.rebuild()
        self.explicit(ISSUE)
        self.issue_events.extend([
            {**self.issue_events[0], "id": identity, "event": kind,
             "label": {"name": "candidate:denied"},
             "created_at": "2026-11-03T00:00:00Z"}
            for identity, kind in ((41, "labeled"), (42, "unlabeled"))
        ])
        with self.assertRaisesRegex(ValueError, "Latest approval"):
            self.authorize()

    def test_explicit_acceptance_revocation_and_supersession(self):
        self.rebuild()
        self.explicit(ISSUE)
        self.authorize()
        (self.root / EXPLICIT_PATH).unlink()
        self.commit("remove explicit acceptance")
        with self.assertRaisesRegex(ValueError, "Missing explicit"):
            self.authorize()
        self.explicit(ISSUE, fingerprint="0" * 64)
        with self.assertRaisesRegex(ValueError, "superseded or inconsistent"):
            self.authorize()

    def boundary_command(self, command, *, revoke_during_archive=False):
        """Run the real CLI and shell with offline HTTP and local Git objects."""
        shutil.copytree(PIPELINE, self.root / "scripts/package-pipeline", dirs_exist_ok=True)
        bindir = self.work / "bin"
        bindir.mkdir(exist_ok=True)
        driver = self.work / "gate-driver.py"
        driver.write_text(
            "import os, runpy, subprocess, sys\n"
            "from pathlib import Path\n"
            "sys.argv = sys.argv[1:]\n"
            "entry = runpy.run_path(sys.argv[0])['main']\n"
            "def sync(root, revision):\n"
            "    subprocess.run(['git', '-C', str(root), 'cat-file', '-e', revision], check=True)\n"
            "snapshot = Path(os.environ['OFFLINE_RESPONSES']).with_name('snapshot.json')\n"
            "def recheck(root, auth):\n"
            "    import json\n"
            "    from live_publication import recheck as real_recheck\n"
            "    def compare(candidate, previous):\n"
            "        assert (candidate, previous) == ('1.63.0-1', '1.62.0-1')\n"
            "        return 1\n"
            "    return real_recheck(root, auth, read=lambda: json.loads(snapshot.read_text()), compare=compare)\n"
            "def prepare(root, *_):\n"
            "    stage = root / 'live-predecessor'\n"
            "    stage.mkdir(exist_ok=True)\n"
            "    (stage / 'state.json').write_bytes(b'fixture prepare receipt')\n"
            "    return 'offline-eligibility'\n"
            "entry(direct=Path(os.environ['OFFLINE_TRANSPORT']), sync=sync, prepare=prepare, recheck=recheck)\n"
        )
        shim = bindir / "python3"
        python = shlex.quote(sys.executable)
        shim.write_text(
            "#!/bin/bash\n"
            'if [[ $# == 4 && $1 == -I && $2 == -B && '
            '${3##*/} == authorize-protected-release.py ]]; then\n'
            f'  exec {python} -I -B {shlex.quote(str(driver))} "$3" "$4"\n'
            "fi\n"
            'if [[ $# == 3 && ${3##*/} == publish-repository.py ]]; then\n'
            '  exec "$GITHUB_WORKSPACE/bin/python3" "$@"\n'
            "fi\n"
            f'exec {python} "$@"\n'
        )
        shim.chmod(0o755)
        offline_gh = bindir / "gh"
        offline_gh.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "if len(sys.argv) != 5 or sys.argv[1:4] != ['api', '--method', 'GET']:\n"
            "    Path(os.environ['OFFLINE_SIDE_EFFECT']).touch()\n"
            "    sys.exit(99)\n"
            "print(json.dumps(json.loads(Path(os.environ['OFFLINE_RESPONSES']).read_text())[sys.argv[4]]))\n"
        )
        offline_gh.chmod(0o755)
        endpoints = (
            f"{gate.REPO}/branches/main", f"{gate.REPO}/actions/workflows/publish-broot.yml",
            ATTEMPT, f"{ATTEMPT}/jobs?per_page=100&page=1",
            *(f"{gate.REPO}/actions/artifacts/{key}" for key in self.artifacts),
            f"{gate.REPO}/issues?state=all&sort=created&direction=asc&per_page=100&page=1",
            ISSUE_API, f"{ISSUE_API}/events?per_page=100&page=1",
            f"{gate.REPO}/commits/{self.selection}/pulls?per_page=100&page=1",
            f"{gate.REPO}/pulls/{SOURCE_PR}", BASE_ENV,
            f"{BASE_ENV}/deployment-branch-policies?per_page=100", f"{RUN_API}/approvals",
        )
        records = self.work / "api.json"
        responses = {endpoint: self.api(endpoint) for endpoint in endpoints}
        records.write_text(json.dumps(responses))
        if (self.root / CONFIG).exists():
            config = json.loads((self.root / CONFIG).read_text())
            config["auth_driver"] = [str(driver), str(self.root / "scripts/package-pipeline/authorize-protected-release.py")]
            if revoke_during_archive:
                revoked = copy.deepcopy(responses)
                revoked[ISSUE_API]["labels"] = []
                for endpoint in revoked:
                    if "/issues?state=all&" in endpoint:
                        revoked[endpoint] = [revoked[ISSUE_API]]
                events = revoked[f"{ISSUE_API}/events?per_page=100&page=1"]
                events.append(dict(events[0], id=41, event="unlabeled",
                                   created_at="2026-11-03T00:00:00Z"))
                config["after-2"] = [["revocation-file", str(records), revoked]]
            (self.root / CONFIG).write_text(json.dumps(config))
        self.git("checkout", "--detach", "-q", self.env["GITHUB_SHA"])
        result = subprocess.run(
            ["bash", "-ec", 'export PATH="$OFFLINE_BIN:$PATH"\n'
             'test "$(command -v gh)" = "$OFFLINE_BIN/gh"\n'
             'test "$(command -v python3)" = "$OFFLINE_BIN/python3"\n' + command],
            cwd=self.root, text=True, capture_output=True,
            env={**os.environ, **self.env, "OFFLINE_BIN": str(bindir),
                 "ADDITIONAL_PACKAGE_FILES": "", "GH_TOKEN": "offline-fixture",
                 "OFFLINE_TRANSPORT": str(self.direct),
                 "GITHUB_ENV": str(self.work / "github-env"),
                 "OFFLINE_RESPONSES": str(records),
                 "OFFLINE_SIDE_EFFECT": str(self.work / "remote-side-effect")},
        )
        self.assertFalse((self.work / "remote-side-effect").exists())
        return result

    def test_attributed_stale_run_stops_the_workflow_before_signing(self):
        workflow = load_workflow((ROOT / WORKFLOW).read_text())
        command = next(step["run"] for step in workflow["jobs"]["publish"]["steps"]
                       if step.get("name") == "Authorize fresh protected release")
        command += "\nprintf '\\nreached-signing\\n'"
        positive = self.boundary_command(command)
        self.assertEqual(positive.returncode, 0, positive.stderr)
        self.assertIn("reached-signing", positive.stdout)
        self.git("checkout", "--detach", "-q", self.current)
        self.write_selection("v1.64.0")
        self.git("add", "--", gate.MANIFEST)
        self.git("commit", "-qm", "superseding source during protected wait")
        self.current = self.git("rev-parse", "HEAD")
        rejected = self.boundary_command(command)
        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        self.assertIn("Protected release refused at signing: Built source was superseded", rejected.stderr)
        self.assertNotIn("reached-signing", rejected.stdout)

    def test_waiting_run_reaches_signing_only_after_irrelevant_changes(self):
        self.authorize()
        command = AUTHORIZER + "\nprintf '\\nreached-signing\\n'"
        self.write("README.md", "unrelated change during protected wait")
        self.git("add", "--", "README.md")
        self.git("commit", "-qm", "unrelated documentation")
        self.current = self.git("rev-parse", "HEAD")
        allowed = self.boundary_command(command)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn("reached-signing", allowed.stdout)

        self.git("checkout", "--detach", "-q", self.current)
        self.write(self.config["recipe"], "changed after protected approval")
        self.git("add", "--", self.config["recipe"])
        self.git("commit", "-qm", "applicable recipe changed")
        self.current = self.git("rev-parse", "HEAD")
        rejected = self.boundary_command(command)
        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        self.assertIn("Applicable package or policy fingerprint changed", rejected.stderr)
        self.assertNotIn("reached-signing", rejected.stdout)

    def assemble_fixture(self):
        auth = self.authorize()
        predecessor = self.candidate_metadata(version="1.62.0-1")
        old = predecessor["filename"]
        output = self.root / "repo-output"
        output.mkdir()
        (output / self.package).write_bytes((self.staged / self.package).read_bytes())
        for name in (self.package + ".sig", *sorted(live.METADATA - {"SHA256SUMS", live.KEY})):
            (output / name).write_text("offline fixture")
        (output / live.KEY).write_bytes((self.root / gate.SIGNING_KEY).read_bytes())
        (output / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n"
            for f in sorted(output.iterdir())
        ))
        (self.root / "archive-state.txt").write_text(f"{FAMILY}\n{self.package}\n{old}\n")
        for name in (old, old + ".sig"):
            self.write(f"archive-output/{name}", f"offline archived {name}")
        original = {
            **{name: (output / name).read_bytes() for name in live.METADATA},
            **{path.name: path.read_bytes() for path in (self.root / "archive-output").iterdir()},
        }
        snapshot = {"repository": gate.REPOSITORY, "release": live.TAG, "release_id": 123,
                    "assets": {name: asset(data, i) for i, (name, data) in enumerate(original.items(), 1)}}
        (self.work / "snapshot.json").write_text(json.dumps(snapshot))
        new = {FAMILY: self.candidate_metadata()}
        def collect(_root, stage, **_kwargs):
            assets = stage / "assets"
            assets.mkdir()
            for name, data in original.items():
                (assets / name).write_bytes(data)
            return snapshot, {FAMILY: predecessor}

        live.prepare(self.root, auth, lambda: auth, read=lambda: snapshot,
                     collect_live=collect,
                     inspect=lambda *_: new, compare=lambda *_: 1)
        config = setup_api(self.root, self.env, snapshot, original, new, history=(FAMILY,))
        config["mock_signatures"] = True
        config["retention"] = auth["retention"]
        (self.root / CONFIG).write_text(json.dumps(config))
        self.env["SIGNING_SUBKEY"] = "A" * 40

    def test_attributed_revoked_run_stops_real_publisher_before_any_remote_mutation(self):
        self.assemble_fixture()
        positive = self.boundary_command(AUTHORIZER.removesuffix("signing") + "mutation")
        self.assertEqual(positive.returncode, 0, positive.stderr)
        self.revoke()
        signing = self.boundary_command(AUTHORIZER + "\nprintf '\\nreached-signing\\n'")
        self.assertEqual(signing.returncode, 1, signing.stderr)
        self.assertIn("Protected release refused at signing: Closed review has no decision", signing.stderr)
        self.assertNotIn("reached-signing", signing.stdout)
        result = self.boundary_command("bash scripts/package-pipeline/publish-repository.sh")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Protected release refused at mutation:", result.stderr)
        self.assertIn("Closed review has no decision", result.stderr)
        self.assertEqual(json.loads((self.root / RESULTS).read_text())["operations"], [])

    def test_revocation_during_archival_blocks_first_live_upload(self):
        self.assemble_fixture()
        old = self.candidate_metadata("1.62.0-1")["filename"]
        result = self.boundary_command("bash scripts/package-pipeline/publish-repository.sh",
                                       revoke_during_archive=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((self.root / RESULTS).read_text())
        self.assertEqual(report["operations"], [
            ["POST", "arch-history-broot", old, 200],
            ["POST", "arch-history-broot", old + ".sig", 200],
        ], result.stderr)
        self.assertEqual(report["refreshes"].count("mutation"), 2)
        self.assertIn("Protected release refused at mutation: Closed review has no decision", result.stderr)

    def test_probe_distinguishes_api_denial_from_sampled_review(self):
        ns = runpy.run_path(str(Path(__file__).with_name("probe_protected_release_api.py")))
        sample = ns["parse_sample"]('{"package":"broot","run":25,"artifact":101,"review_run":null}')
        self.issue["title"] = f"Package candidate: wezterm @ {ns['SOURCE']}"
        self.issue["body"] = f"- Package: `wezterm`\n- Candidate: `{ns['SOURCE']}`"
        self.record_merge(ns["ORIGIN"], ns["PULL"])
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(ns["probe"](self.root, self.api, sample, lambda *_: None), [])
        self.assertIn("PASS historical deployment review response", output.getvalue())

        def denied(endpoint):
            if endpoint == BASE_ENV:
                raise subprocess.CalledProcessError(1, ["gh"], stderr="HTTP 403")
            if endpoint == f"{RUN_API}/approvals":
                return []
            return self.api(endpoint)

        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(ns["probe"](self.root, denied, sample, lambda *_: None), [
                "environment detail", "current environment policy",
                "historical deployment review response",
            ])
        self.assertIn("HTTP 403", output.getvalue())
        self.assertIn("Review endpoint returned no sampled approval evidence", output.getvalue())


class ProtectedBoundaryTests(unittest.TestCase):
    def test_registry_matches_exact_publisher_job_names(self):
        self.assertEqual({spec.workflow for spec in CONTRACTS.values()}, PUBLISHERS)
        for family, spec in CONTRACTS.items():
            with self.subTest(family=family):
                doc = load_workflow((WORKFLOWS / spec.workflow).read_text())
                self.assertEqual(doc["env"]["PACKAGE_NAME"], family)
                self.assertEqual(doc["jobs"]["publish"]["name"], PUBLISHER_JOBS[family])

    def test_api_probe_is_read_only_and_excludes_native_job(self):
        workflow = load_workflow((WORKFLOWS / "test-package-pipeline.yml").read_text())
        probe = workflow["jobs"]["release-api-probe"]
        self.assertEqual(probe["permissions"], {**PUBLICATION_PERMISSIONS, "contents": "read"})
        self.assertNotIn("environment", probe)
        self.assertNotIn("container", probe)
        self.assertIn("inputs.api_probe != ''", probe["if"])
        self.assertIn("inputs.api_probe == ''", workflow["jobs"]["validate"]["if"])
        checkout, evidence = probe["steps"]
        self.assertIs(checkout["with"]["persist-credentials"], False)
        self.assertEqual(evidence["env"]["GH_TOKEN"], "${{ github.token }}")
        self.assertEqual(evidence["run"],
                         "python3 -I -B tests/package-pipeline/probe_protected_release_api.py")
        self.assertNotIn("secrets.", repr(probe))

    def test_thirteen_manual_publishers_reject_at_real_preflight_before_signing(self):
        workflows = sorted(WORKFLOWS.glob("publish-*.yml"))
        self.assertEqual({path.name for path in workflows}, PUBLISHERS)
        self.assertEqual(len(workflows), 13)
        for path in workflows:
            with self.subTest(workflow=path.name):
                doc = load_workflow(path.read_text())
                self.assertIn("workflow_dispatch", doc["on"])
                job = doc["jobs"]["publish"]
                self.assertEqual(job["environment"], {"name": "arch-repo-publish"})
                self.assertEqual(job["concurrency"]["group"], "arch-repo-publish")
                self.assertIs(job["concurrency"]["cancel-in-progress"], False)
                self.assertEqual(job["permissions"], PUBLICATION_PERMISSIONS)
                self.assertEqual(job["env"], {
                    f"TRANSPORT_{key.upper()}": "${{ needs.validate.outputs.transport_" + key + " }}"
                    for key in ("ids", "digest", "attempt", "version")
                })
                commands = [step.get("run") for step in job["steps"]]
                start = commands.index(AUTHORIZER)
                self.assertEqual(commands[start + 1:start + 3], [SIGNER, PUBLISHER])
                result = subprocess.run(
                    ["bash", "-ec", commands[start] + "\nprintf reached-signing"],
                    cwd=ROOT, env={**os.environ, "GH_TOKEN": "offline-fixture",
                                   "PACKAGE_NAME": doc["env"]["PACKAGE_NAME"],
                                   "GITHUB_REPOSITORY": "wrong/repository"},
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Protected release refused at signing", result.stderr)
                self.assertNotIn("reached-signing", result.stdout)

    def test_shared_mutation_entry_point_refuses_missing_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            gh = root / "gh"
            gh.write_text('#!/bin/sh\ntouch contacted-github\nexit 99\n')
            gh.chmod(0o755)
            env = {**os.environ, "GH_TOKEN": "offline-fixture", "GH_REPO": live.REPOSITORY,
                   "RELEASE_TAG": live.TAG, "REPO_NAME": "t4t3z0r", "SIGNING_SUBKEY": "A" * 40,
                   "PATH": str(root) + os.pathsep + os.environ["PATH"]}
            env.pop(live.AUTHORITY_ENV, None)
            result = subprocess.run(["bash", str(PIPELINE / "publish-repository.sh")],
                                    cwd=root, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Protected release refused at mutation", result.stderr)
            self.assertFalse((root / "contacted-github").exists())

    def test_historical_recovery_keeps_its_separate_journal_entry(self):
        maintenance = runpy.run_path(str(PIPELINE / "maintain-history.py"))
        self.assertEqual(maintenance["WORKFLOW"], "maintain-package-history.yml")
        workflow = load_workflow((WORKFLOWS / "maintain-package-history.yml").read_text())
        recover = workflow["jobs"]["recover"]
        inspect = workflow["jobs"]["inspect"]
        self.assertEqual(set(workflow["on"]), {"workflow_dispatch"})
        self.assertEqual(recover["name"], maintenance["RECOVERY_JOB"])
        self.assertEqual(recover["environment"], {"name": ENVIRONMENT})
        self.assertEqual(recover["permissions"], {"actions": "read", "contents": "write"})
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(inspect.get("permissions", workflow["permissions"]), {"contents": "read"})
        self.assertNotIn("environment", inspect)
        for job in (recover, inspect):
            self.assertEqual(job["concurrency"], {
                "group": ENVIRONMENT, "cancel-in-progress": False, "queue": "max",
            })
            self.assertEqual(job["steps"][1]["with"], {"persist-credentials": False})
            self.assertNotIn("secrets.", json.dumps(job))
        step = recover["steps"][-1]
        self.assertEqual(step["run"], "python -I -B scripts/package-pipeline/maintain-history.py --recover")
        self.assertEqual(step["env"], {
            "GH_TOKEN": "${{ github.token }}", "GH_REPO": "${{ github.repository }}",
            "HISTORICAL_MAINTENANCE_MODE": "${{ inputs.mode }}",
        })


if __name__ == "__main__":
    unittest.main()
