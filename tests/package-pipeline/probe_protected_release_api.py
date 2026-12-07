#!/usr/bin/env python3
"""Probe read access to release evidence with the CI job's own GitHub token."""

import json
import os
import re
import runpy
import subprocess
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
gate = runpy.run_path(str(ROOT / "scripts/package-pipeline/authorize-protected-release.py"))
from github_candidate_issues import issue_history
from github_validation_history import fetch_pages, github_api, run_attempt_evidence
from merged_selection_validation import SHA, associated_merge, collection, owner_merge, require
from package_release_contract import VALIDATION_JOBS, workflow_file
from package_transport import transport_prefix, unique_object
from release_approval_policy import ENVIRONMENT, REPOSITORY, verify, verify_admission

REPO = f"repos/{REPOSITORY}"
REPOSITORY_ID = gate["REPOSITORY_ID"]
ISSUE = 20
PULL = 24
ORIGIN = "93d76b194acdd8468ec3173ea99749e8b24006b3"
SOURCE = "89e01990a5ad0b30e67d84d68b2fc4ad4eb71276"


def parse_sample(raw):
    sample = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(sample, dict) and sample.keys() ==
            {"package", "run", "artifact", "review_run"},
            "Expected package, run, artifact and review_run")
    require(isinstance(sample["package"], str) and sample["package"] in VALIDATION_JOBS,
            "Unsupported package sample")
    for key in ("run", "artifact", "review_run"):
        value = sample[key]
        require((key == "review_run" and value is None) or
                (type(value) is int and 0 < value < 10**20), f"Invalid sample {key}")
    return sample


def probe(root, read, sample, sync):
    matches = gate["object_matches"]
    package, run_id, artifact_id = (sample[key] for key in ("package", "run", "artifact"))
    environment = f"{REPO}/environments/{ENVIRONMENT}"
    review_run = f"{REPO}/actions/runs/{sample['review_run'] or run_id}"
    workflow = workflow_file(package)
    errors = []

    @cache
    def api(endpoint):
        try:
            result = read(endpoint)
        except subprocess.CalledProcessError as exc:
            status = re.search(r"\bHTTP ([0-9]{3})\b", exc.stderr or "")
            raise ValueError(f"GET {endpoint} failed ({status[0] if status else 'gh error'})") from None
        print(f"GET {endpoint} readable")
        return result

    def check(label, operation):
        try:
            operation()
        except (ValueError, TypeError, AttributeError, KeyError, OSError,
                subprocess.CalledProcessError) as exc:
            print(f"FAIL {label}: {exc}")
            errors.append(label)
        else:
            print(f"PASS {label}")

    def main_branch():
        revision = gate["read_main"](api)
        sync(root, revision)
        gate["git"](root, "cat-file", "-e", f"{revision}^{{commit}}")

    def workflow_registration():
        registered = api(f"{REPO}/actions/workflows/{workflow}")
        require(registered.get("path") == f".github/workflows/{workflow}" and
                type(registered.get("id")) is int and registered["id"] > 0,
                "Workflow registration response is incomplete")
        return registered["id"]

    def run_attempt():
        run, jobs = run_attempt_evidence(api, REPOSITORY, run_id, 1)
        revision, branch = run["head_sha"], run["head_branch"]
        require(SHA.fullmatch(revision) and isinstance(branch, str) and branch and
                run.get("event") == "workflow_dispatch" and
                run.get("workflow_id") == workflow_registration(),
                "Sample does not describe the expected publisher workflow")
        for key in ("repository", "head_repository"):
            require(matches(run.get(key), {"id": REPOSITORY_ID, "full_name": REPOSITORY}),
                    "Sample repository identity is incomplete")
        producers = [j for j in jobs if j.get("name") == VALIDATION_JOBS[package]]
        require(len(producers) == 1 and matches(producers[0], {
            "run_id": run_id, "head_sha": revision, "status": "completed",
            "conclusion": "success",
        }), "Sample has no successful attributed producer")
        return revision, branch

    def artifact_metadata():
        artifact = api(f"{REPO}/actions/artifacts/{artifact_id}")
        prefix = transport_prefix(package, str(run_id), "1")
        require(matches(artifact, {"id": artifact_id, "expired": False}) and
                re.fullmatch(re.escape(prefix) + r"-(?:manifest\.json|[1-6]\.pkg\.tar\.zst)",
                             artifact.get("name", "")) and
                re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest", "")),
                "Sample direct artifact is unavailable or its metadata is incomplete")
        revision, branch = run_attempt()
        require(matches(artifact.get("workflow_run"), {
            "id": run_id, "repository_id": REPOSITORY_ID,
            "head_repository_id": REPOSITORY_ID, "head_branch": branch,
            "head_sha": revision,
        }), "Artifact workflow attribution differs from the sample run")

    def issue_inventory():
        require(any(issue["number"] == ISSUE for issue in issue_history(api)),
                "Known issue absent from complete inventory")

    def candidate_issue():
        issue, _, _ = gate["candidate_evidence"](api, "wezterm", SOURCE)
        require(issue is not None and issue["number"] == ISSUE,
                "Known candidate evidence is unavailable")

    def source_merge():
        pull = associated_merge(api, ORIGIN)
        require(pull is not None and pull["number"] == PULL,
                "Known owner merge is absent from the commit association")
        owner_merge(pull, ORIGIN)

    def deployment_review():
        reviews = api(f"{review_run}/approvals")
        require(isinstance(reviews, list) and reviews,
                "Review endpoint returned no sampled approval evidence")
        verify_admission(api, review_run)

    for label, operation in (
        ("current main and authenticated Git fetch", main_branch),
        ("workflow registration", workflow_registration),
        ("attempt jobs endpoint", lambda: fetch_pages(
            api, f"{REPO}/actions/runs/{run_id}/attempts/1/jobs", "jobs")),
        ("workflow attempt and job metadata", run_attempt),
        ("immutable direct artifact metadata", artifact_metadata),
        ("issue inventory", issue_inventory),
        ("issue detail", lambda: api(f"{REPO}/issues/{ISSUE}")),
        ("issue events", lambda: collection(api, f"{REPO}/issues/{ISSUE}/events")),
        ("current candidate evidence", candidate_issue),
        ("merged pull detail", lambda: api(f"{REPO}/pulls/{PULL}")),
        ("associated owner merge", source_merge),
        ("environment detail", lambda: api(environment)),
        ("deployment branch policies", lambda: api(f"{environment}/deployment-branch-policies?per_page=100")),
        ("current environment policy", lambda: verify(api)),
        ("historical deployment review response", deployment_review),
    ):
        check(label, operation)
    return errors


def main():
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY and
            os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
            os.environ.get("GITHUB_JOB") == "release-api-probe" and
            bool(os.environ.get("GH_TOKEN")), "Expected the read-only dispatch job")
    expected = os.environ.get("EXPECTED_REVISION", "")
    require(SHA.fullmatch(expected) and expected == os.environ.get("GITHUB_SHA") ==
            gate["git"](ROOT, "rev-parse", "HEAD"), "Qualification revision mismatch")
    sample = parse_sample(os.environ["API_PROBE_SAMPLE"])
    errors = probe(ROOT, github_api, sample, gate["fetch_main"])
    print("Scope: read access and sampled payload contracts only. Live admission and serialization require separate qualification.")
    return bool(errors)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, KeyError) as exc:
        raise SystemExit(f"Probe refused: {exc}") from None
