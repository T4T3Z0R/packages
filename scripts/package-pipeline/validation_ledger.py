#!/usr/bin/env python3
"""Classify GitHub Actions validation evidence without mutating state."""

import re

from package_release_contract import SUPPORTED, TEMPLATE_PACKAGES, VALIDATION_JOBS

SHA = re.compile(r"[0-9a-f]{40}\Z")
FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")

PROTECTED_JOB_PREFIXES = (
    "Sign and publish",
    "Notify signing approval ready",
)


def unsigned_validation_steps(validation, package):
    """Classify the source binding and upload steps of the unsigned job."""
    steps = validation.get("steps", [])
    if package in TEMPLATE_PACKAGES:
        bound = [step for step in steps
                 if step.get("name") == "Verify selected manifest source"]
        if len(bound) != 1 or bound[0].get("conclusion") != "success":
            return "retry"

    uploads = [
        step for step in steps
        if step.get("name") == "Upload unsigned candidate and evidence"
    ]
    if len(uploads) != 1 or uploads[0].get("conclusion") != "success":
        return "manual_review"
    identities = [step for step in steps
                  if step.get("name") == "Require exact unsigned candidate artifact identity"]
    if identities and (len(identities) != 1 or identities[0].get("conclusion") != "success"):
        return "manual_review"
    return "validated"


def classify(run, jobs, artifacts, *, package, target, fingerprint):
    """Return validated, in_flight, retry or unrelated.

    fingerprint(commit_sha, package) must independently verify the
    historical Git tree and return its package fingerprint.
    """
    if package not in SUPPORTED:
        raise ValueError("Unsupported package")
    if not FINGERPRINT.fullmatch(target):
        raise ValueError("Invalid target fingerprint")

    if run.get("event") != "workflow_dispatch":
        return "unrelated"

    sha = run.get("head_sha")
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise ValueError("Missing verified run commit")

    historical = fingerprint(sha, package)
    if not FINGERPRINT.fullmatch(historical):
        raise ValueError("Invalid historical fingerprint")

    if historical != target:
        return "unrelated"

    status = run.get("status")
    if status in ("queued", "pending", "in_progress", "waiting", "requested"):
        return "in_flight"

    if status != "completed":
        raise ValueError("Unrecognized workflow status")

    matches = [job for job in jobs if job.get("name") == VALIDATION_JOBS[package]]
    if len(matches) != 1:
        return "manual_review"
    validation = matches[0]
    conclusion = run.get("conclusion")
    if validation.get("conclusion") != "success":
        return "manual_review" if conclusion == "success" else "retry"

    steps_result = unsigned_validation_steps(validation, package)
    if steps_result != "validated":
        return steps_result if conclusion == "success" else "manual_review"

    protected = [
        job for job in jobs
        if any(
            job.get("name", "").startswith(prefix)
            for prefix in PROTECTED_JOB_PREFIXES
        )
    ]
    if len(protected) != 2:
        return "manual_review"

    notifications = [
        job for job in protected
        if job.get("name") == "Notify signing approval ready"
    ]
    publications = [
        job for job in protected
        if job.get("name", "").startswith("Sign and publish")
    ]
    if len(notifications) != 1 or len(publications) != 1:
        return "manual_review"

    states = (
        notifications[0].get("conclusion"),
        publications[0].get("conclusion"),
    )
    # The mandatory identity step identifies the revised workflow contract.
    # Historical runs keep the original paired-job semantics.
    identity_steps = [step for step in validation.get("steps", [])
                      if step.get("name") == "Require exact unsigned candidate artifact identity"]
    independent = len(identity_steps) == 1 and identity_steps[0].get("conclusion") == "success"
    optional = notifications[0]
    notification_state, publication_state = states
    published = conclusion == "success" and states == ("success", "success")
    if independent and publication_state == "success":
        published = (
            notification_state in ("success", "failure", "cancelled", "timed_out", "skipped")
            and conclusion in ("success", "failure", "cancelled", "timed_out")
            and (conclusion == "success" or notification_state in ("failure", "cancelled", "timed_out"))
            and all(job is optional or job.get("conclusion") in ("success", "skipped") for job in jobs)
        )
    if not published and (conclusion != "success" or states != ("skipped", "skipped")):
        return "manual_review"

    run_id = run.get("id")
    attempt = run.get("run_attempt")
    if type(run_id) is not int or run_id <= 0:
        return "retry"
    if type(attempt) is not int or attempt <= 0:
        return "retry"

    # A successful protected publishing job proves completion.
    # Its temporary unsigned artifact may expire afterward.
    if published:
        return "published"

    expected = f"{package}-{run_id}-{attempt}-candidate"

    matching_artifacts = [
        artifact for artifact in artifacts
        if artifact.get("name") == expected
        and artifact.get("expired") is False
        and isinstance(artifact.get("size_in_bytes"), int)
        and artifact["size_in_bytes"] > 0
    ]

    if len(matching_artifacts) != 1:
        return "retry"

    return "validated"
