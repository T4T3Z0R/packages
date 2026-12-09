#!/usr/bin/env python3
"""Read fresh, bounded authority for an ordinary protected publication."""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from github_candidate_issues import issue_history
from github_validation_history import github_api, run_attempt_evidence
from live_publication import (
    AUTHORITY_ENV, anchored_prepared, binding, prepare as prepare_live, prepared_bytes,
    recheck as recheck_live,
)
from merged_selection_validation import (
    SHA, TITLE, associated_merge, changed_source, collection,
    owner_approval_at_merge, owner_merge, require, verify_candidate_issue,
    verify_selection_link,
)
from package_fingerprint import fingerprint, git
from package_release_contract import VALIDATION_JOBS, output_contract, workflow_file
from package_transport import (
    directory, load_verified_manifest, positive_identity, transfer,
    transport_prefix, unique_object, verify_artifact_ids,
)
from release_approval_policy import REPOSITORY, verify_admission
from select_package_validation import changed_paths

REPO = f"repos/{REPOSITORY}"
# Stable repository identity recorded in W01 Actions artifact evidence.
REPOSITORY_ID = 1345506543
MANIFEST = "arch/packages/manifest.json"
RETENTION = "arch/packages/retention.json"
SIGNING_KEY = "arch/keys/t4t3z0r-package-signing.asc"
DIRECT = Path("/tmp/w01-package-transport/package-direct")
SOURCE_FIELDS = (
    "source_ref", "upstream", "release_policy", "tracking_ref", "status",
    "auto_publish",
)


def object_matches(record, expected):
    return isinstance(record, dict) and all(
        field in record and type(record[field]) is type(value)
        and record[field] == value for field, value in expected.items()
    )


def verify_execution(root, api, env, package):
    workflow = f".github/workflows/{workflow_file(package)}"
    require(object_matches(dict(env), {
        "GITHUB_REPOSITORY": REPOSITORY, "GH_REPO": REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
        "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/{workflow}@refs/heads/main",
        "GITHUB_JOB": "publish", "RELEASE_TAG": "arch-repo",
    }), "Unexpected protected publisher context")
    revision = env.get("GITHUB_SHA", "")
    require(SHA.fullmatch(revision) and env.get("GITHUB_WORKFLOW_SHA") == revision
            and git(root, "rev-parse", "HEAD") == revision,
            "Publisher checkout or workflow revision mismatch")
    run_id = int(positive_identity(env.get("GITHUB_RUN_ID")))
    attempt = int(positive_identity(env.get("GITHUB_RUN_ATTEMPT")))
    producer = int(positive_identity(env.get("TRANSPORT_ATTEMPT")))
    # Review history is scoped to the run, with no attempt attribution.
    require(attempt == producer == 1,
            "Protected publication requires a first attempt and its own producer")
    registered = api(f"{REPO}/actions/workflows/{workflow_file(package)}")
    require(isinstance(registered, dict) and registered.get("path") == workflow
            and type(registered.get("id")) is int and registered["id"] > 0,
            "Publisher workflow registration mismatch")
    run, jobs = run_attempt_evidence(api, REPOSITORY, run_id, attempt)
    require(object_matches(run, {
        "id": run_id, "run_attempt": attempt, "workflow_id": registered["id"],
        "head_sha": revision, "head_branch": "main", "event": "workflow_dispatch",
        "status": "in_progress",
    }), "Publisher run, workflow or attempt mismatch")
    for field in ("repository", "head_repository"):
        require(object_matches(run.get(field), {
            "id": REPOSITORY_ID, "full_name": REPOSITORY,
        }), "Publisher run repository mismatch")

    for name, matches, status, conclusion in (
        ("producer", [j for j in jobs if j.get("name") == VALIDATION_JOBS[package]],
         "completed", "success"),
        ("publisher", [j for j in jobs if isinstance(j.get("name"), str)
                       and j["name"].startswith("Sign and publish approved ")],
         "in_progress", None),
    ):
        require(len(matches) == 1 and object_matches(matches[0], {
            "run_id": run_id, "head_sha": revision,
            "status": status, "conclusion": conclusion,
        }) and ("run_attempt" not in matches[0]
                or object_matches(matches[0], {"run_attempt": attempt})),
            f"Missing successful producer or active protected job: {name}")
    return revision, run_id, producer


def verify_artifacts(api, env, package, revision, run, producer, direct, staged):
    version = env.get("TRANSPORT_VERSION")
    digest = env.get("TRANSPORT_DIGEST")
    manifest = load_verified_manifest(
        direct, family=package, version=version, run=str(run),
        attempt=str(producer), manifest_sha256=digest,
    )
    records = manifest["files"]
    ids = verify_artifact_ids(env.get("TRANSPORT_IDS"), len(records))
    files = [record["filename"] for record in records]
    require([env.get("PACKAGE_FILE"), *env.get("ADDITIONAL_PACKAGE_FILES", "").split()]
            == files, "Staged candidate filenames do not match transport")
    if staged.name == "package-output":
        require({file.name for file in directory(staged).iterdir()} == set(files),
                "Unexpected signing candidate inventory")
    else:
        directory(staged)
    for record in records:
        transfer(staged / record["filename"], None, record["sha256"], record["size"])

    prefix = transport_prefix(package, str(run), str(producer))
    expected = [(r["transport"], r["sha256"]) for r in records]
    expected.append((f"{prefix}-manifest.json", digest))
    for identity, (name, sha256) in zip(ids, expected, strict=True):
        artifact = api(f"{REPO}/actions/artifacts/{identity}")
        require(object_matches(artifact, {
            "id": int(identity), "name": name, "digest": f"sha256:{sha256}",
            "expired": False,
        }) and object_matches(artifact.get("workflow_run"), {
            "id": run, "repository_id": REPOSITORY_ID,
            "head_repository_id": REPOSITORY_ID, "head_branch": "main",
            "head_sha": revision,
        }), f"Artifact identity or digest mismatch: {name}")
    return manifest, ids


def read_git_json(root, revision, path, *, optional=False):
    if optional and not git(root, "ls-tree", revision, "--", path):
        return None
    return json.loads(git(root, "show", f"{revision}:{path}"),
                      object_pairs_hook=unique_object)


def selection_origin(root, revision, package, manifest):
    """Find the first-parent change that established this selection."""
    def selection(document):
        if document is None:
            return None
        require(type(document.get("schema_version")) is int
                and document["schema_version"] == 1, "Invalid package manifest schema")
        config = document["packages"].get(package)
        if config is None:
            return None
        return tuple(config.get(field) for field in SOURCE_FIELDS)

    selected = selection(manifest)
    for commit in git(root, "log", "--first-parent", "--format=%H",
                      revision, "--", MANIFEST).splitlines():
        lineage = git(root, "rev-list", "--parents", "-n", "1", commit).split()
        before = (read_git_json(root, lineage[1], MANIFEST, optional=True)
                  if len(lineage) > 1 else None)
        if selection(before) != selected:
            return commit, before
    raise ValueError("Current selection has no complete Git history")


def retention_counts(root, revision, package):
    retention = read_git_json(root, revision, RETENTION)
    require(type(retention.get("schema_version")) is int
            and retention["schema_version"] == 1, "Invalid retention policy schema")
    contract = output_contract(package)
    counts = {
        name: retention["previous_versions"].get(name, retention["default_previous_versions"])
        for name in (*contract.required, *contract.optional)
    }
    require(all(type(count) is int and count >= 0 for count in counts.values()),
            "Invalid applicable retention policy")
    return counts


def policy_fingerprint(root, revision, package):
    counts = retention_counts(root, revision, package)
    key = git(root, "rev-parse", "--verify", f"{revision}:{SIGNING_KEY}")
    return hashlib.sha256(json.dumps(
        {"retention": counts, "public_key": key}, sort_keys=True,
        separators=(",", ":"),
    ).encode()).hexdigest()


def candidate_evidence(api, package, source):
    title = f"Package candidate: {package} @ {source}"
    require(TITLE.fullmatch(title), "Invalid selected source identity")
    matches = []
    for issue in issue_history(api):
        body = issue.get("body")
        require("body" in issue and (body is None or isinstance(body, str))
                and isinstance(issue.get("title"), str) and bool(issue["title"]),
                "Incomplete issue inventory")
        lines = (body or "").splitlines()
        if (issue["title"] == title or
                (f"- Package: `{package}`" in lines and f"- Candidate: `{source}`" in lines)):
            matches.append(issue)
    require(len(matches) <= 1, "Ambiguous candidate issue evidence")
    if not matches:
        return None, None, None
    issue = matches[0]
    endpoint = f"{REPO}/issues/{issue['number']}"
    history = collection(api, f"{endpoint}/events")
    live = api(endpoint)
    for field in ("id", "number", "title", "body", "user", "labels", "state"):
        require(isinstance(live, dict) and field in issue and field in live
                and live[field] == issue[field], "Candidate issue changed during review")
    require("pull_request" not in live, "Candidate issue identifies a PR")
    approval = verify_candidate_issue(live, history, package, source)
    return live, history, approval


def acceptance_binding(source, origin, inputs, issue, approval):
    return {
        "schema": 2, "source_ref": source, "source_revision": origin,
        "fingerprint": inputs[0], "policy_fingerprint": inputs[1],
        "candidate_issue": issue["number"] if issue else None,
        "approval_event": approval.event_id if approval else None,
    }


def validate_explicit_acceptance(record, expected, package):
    require(isinstance(record, dict) and record.keys() == expected.keys()
            and type(record["schema"]) is int and record["schema"] == 2
            and isinstance(record["source_ref"], str)
            and TITLE.fullmatch(f"Package candidate: {package} @ {record['source_ref']}")
            and isinstance(record["source_revision"], str)
            and SHA.fullmatch(record["source_revision"])
            and all(isinstance(record[key], str) and re.fullmatch(r"[0-9a-f]{64}", record[key])
                    for key in ("fingerprint", "policy_fingerprint")),
            "Malformed explicit release acceptance")
    issue, event = record["candidate_issue"], record["approval_event"]
    require((issue is None and event is None)
            or (type(issue) is int and issue > 0 and type(event) is int and event > 0),
            "Malformed explicit release acceptance issue and approval binding")
    require(issue == expected["candidate_issue"],
            "Explicit release acceptance is inconsistent with the current candidate issue")
    require(object_matches(record, expected),
            "Explicit release acceptance is superseded or inconsistent with current inputs or approval")


def accept_selection(root, api, current, package, source, origin, before, inputs):
    issue, history, approval = candidate_evidence(api, package, source)
    historical_authority = None
    merge = associated_merge(api, origin)
    if merge is not None:
        body = merge.get("body")
        require("body" in merge and (body is None or isinstance(body, str)),
                "Malformed source PR evidence")
        if body and ("Review issue:" in body or "t4t3z0r:source-selection:" in body):
            require(merge["base"].get("repo", {}).get("full_name") == REPOSITORY,
                    "Source selection merge belongs to another repository")
            at_merge = read_git_json(root, origin, MANIFEST)
            change = changed_source(before, at_merge)
            require(change is not None and change[0] == package and change[2] == source,
                    "Source selection does not match the linked merge")
            merged_at = verify_selection_link(
                merge, issue, origin, package, change[1], source)
            historical = owner_approval_at_merge(history, merged_at)
            if approval == historical and inputs == (
                    fingerprint(root, origin, package),
                    policy_fingerprint(root, origin, package)):
                historical_authority = {
                    "mode": "source-selection", "issue": issue["number"],
                    "approval_event": approval.event_id, "merge": origin,
                }

    path = f".github/release-acceptance/{package}.json"
    entry = git(root, "ls-tree", current, "--", path)
    if not entry:
        require(historical_authority is not None, "Missing explicit release acceptance")
        return historical_authority

    # A present record selects explicit authority. Invalid records must never
    # fall back to historical authority, including a JSON null at this path.
    require(entry.split(maxsplit=1)[0] in {"100644", "100755"},
            "Explicit release acceptance must be a regular Git file")
    try:
        explicit = read_git_json(root, current, path)
    except ValueError as exc:
        raise ValueError(f"Malformed explicit release acceptance: {exc}") from exc
    expected = acceptance_binding(source, origin, inputs, issue, approval)
    validate_explicit_acceptance(explicit, expected, package)
    revision = git(root, "log", "-1", "--first-parent", "--format=%H",
                   current, "--", path)
    require(SHA.fullmatch(revision) and
            changed_paths(root, f"{revision}^1", revision) == {path},
            "Explicit acceptance must be a dedicated package record change")
    merge = associated_merge(api, revision)
    require(merge is not None, "Explicit acceptance has no merged owner PR")
    merged_at = owner_merge(merge, revision)
    require(approval is None or approval.created_at < merged_at,
            "Explicit acceptance predates the current owner approval")
    require(merge["base"].get("repo", {}).get("full_name") == REPOSITORY,
            "Explicit acceptance merge belongs to another repository")
    return {"mode": "explicit", "issue": expected["candidate_issue"],
            "approval_event": expected["approval_event"], "merge": revision}


def read_main(api):
    branch = api(f"{REPO}/branches/main")
    sha = branch["commit"]["sha"]
    require(branch.get("name") == "main" and isinstance(sha, str)
            and SHA.fullmatch(sha), "Missing current main revision")
    return sha


def fetch_main(root, revision):
    url = f"https://github.com/{REPOSITORY}.git"
    args = [
        "git", "-C", str(root), "-c", "http.followRedirects=false",
        "-c", "credential.helper=",
        f"--config-env=http.{url}.extraheader=W02_FETCH_AUTH",
        "fetch", "--no-tags", "--no-recurse-submodules",
    ]
    if git(root, "rev-parse", "--is-shallow-repository") == "true":
        args.append("--unshallow")
    token = base64.b64encode(f"x-access-token:{os.environ['GH_TOKEN']}".encode()).decode()
    subprocess.run([*args, url, revision], check=True, capture_output=True,
                   env={**os.environ, "GIT_TERMINAL_PROMPT": "0",
                        "W02_FETCH_AUTH": f"Authorization: Basic {token}"})
    require(git(root, "rev-parse", "--is-shallow-repository") == "false",
            "Incomplete main history")


def authorize(root, api, env, direct, staged, sync=fetch_main):
    package = env.get("PACKAGE_NAME")
    revision, run, producer = verify_execution(root, api, env, package)
    signer = env.get("SIGNING_SUBKEY", "").upper()
    require(re.fullmatch(r"[0-9A-F]{40}", signer), "Full signing fingerprint required")
    manifest, ids = verify_artifacts(api, env, package, revision, run, producer,
                                     direct, staged)
    inputs = (fingerprint(root, revision, package),
              policy_fingerprint(root, revision, package))
    built = read_git_json(root, revision, MANIFEST)
    source = built["packages"][package]["source_ref"]
    for _ in range(3):
        current = read_main(api)
        sync(root, current)
        git(root, "merge-base", "--is-ancestor", revision, current)
        selected = read_git_json(root, current, MANIFEST)
        config = selected["packages"].get(package)
        require(isinstance(config, dict) and config.get("source_ref") == source,
                "Built source was superseded on main")
        require(inputs == (fingerprint(root, current, package),
                           policy_fingerprint(root, current, package)),
                "Applicable package or policy fingerprint changed on main")
        origin, before = selection_origin(root, current, package, selected)
        require(selection_origin(root, revision, package, built)[0] == origin,
                "Built source belongs to a superseded selection")
        acceptance = accept_selection(root, api, current, package, source,
                                      origin, before, inputs)
        environment = verify_admission(api, f"{REPO}/actions/runs/{run}")
        if current == read_main(api):
            return {
                "operation": "ordinary", "repository": REPOSITORY,
                "workflow": workflow_file(package),
                "package": package, "source": source, "main": current,
                "revision": revision, "fingerprint": inputs[0],
                "policy_fingerprint": inputs[1], "acceptance": acceptance,
                "environment_id": environment, "run": run,
                "producer_attempt": producer, "execution_attempt": 1,
                "artifacts": ids, "version": manifest["version"],
                "manifest_sha256": env["TRANSPORT_DIGEST"], "signing_subkey": signer,
                "files": manifest["files"], "retention": retention_counts(root, revision, package),
            }
    raise ValueError("Main kept moving during protected release authorization")


def describe(root, api, package):
    require(bool(package), "Package family required")
    require(git(root, "rev-parse", "--is-shallow-repository") == "false",
            "Complete checkout history required")
    revision = git(root, "rev-parse", "HEAD")
    inputs = (fingerprint(root, revision, package),
              policy_fingerprint(root, revision, package))
    manifest = read_git_json(root, revision, MANIFEST)
    source = manifest["packages"][package]["source_ref"]
    origin, _ = selection_origin(root, revision, package, manifest)
    issue, _, approval = candidate_evidence(api, package, source)
    return acceptance_binding(source, origin, inputs, issue, approval)


def main(*, direct=DIRECT, sync=fetch_main, prepare=prepare_live, recheck=recheck_live):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boundary", choices=("signing", "mutation", "selection", "describe"))
    parser.add_argument("package", nargs="?")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    try:
        if args.boundary == "describe":
            print(json.dumps(describe(root, github_api, args.package), indent=2))
            return
        require(args.package is None, "Unexpected publisher argument")
        require(Path.cwd() == root and bool(os.environ.get("GH_TOKEN")),
                "Protected checkout and workflow token required")
        staged = root / ("package-output" if args.boundary == "signing" else "repo-output")
        def refresh():
            return authorize(root, github_api, os.environ, direct, staged, sync)

        auth = refresh()
        if args.boundary == "signing":
            require(AUTHORITY_ENV not in os.environ, "Existing prepared displacement authority")
            predecessor = prepare(root, auth, refresh)
            digest = hashlib.sha256(prepared_bytes(root)).hexdigest()
            with Path(os.environ["GITHUB_ENV"]).open("a", encoding="ascii") as output:
                output.write(f"{AUTHORITY_ENV}={digest}\n")
        else:
            state = anchored_prepared(root, os.environ)
            require(state["authorization"] == binding(auth),
                    "Release authorization changed after preflight")
            if args.boundary == "selection":
                print(json.dumps(auth, sort_keys=True))
                return
            predecessor = recheck(root, auth)
        print(json.dumps({**auth, "live_predecessor": predecessor}, sort_keys=True))
    except (KeyError, AttributeError, TypeError, ValueError, OSError,
            subprocess.SubprocessError) as exc:
        parser.exit(1, f"Protected release refused at {args.boundary}: {exc}\n")


if __name__ == "__main__":
    main()
