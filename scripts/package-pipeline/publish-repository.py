"""Verify ordinary publication and persist its exact predecessor before rolling writes."""

import hashlib
import json
import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

PIPELINE = Path(__file__).resolve().parent
sys.path.insert(0, str(PIPELINE))

from exact_release_assets import file_content
from live_publication import (
    KEY, METADATA, REPOSITORY, STAGING, TAG, anchored_prepared, binding, canonical_json,
    check_snapshot, content, displaced, inventory, package_index, require, snapshot,
    transition_intent, verify_databases, verify_support_files,
)
from package_transport import directory, identity, unique_object
from publication_recovery import RecoveryStore, archive_evidence


def archive_files(root, authority):
    expected = {}
    lines = ["batch-v2"] if len(authority["outputs"]) > 1 else []
    for item in authority["outputs"]:
        candidate, original = item["candidate"], item["original"]
        lines.extend((candidate["name"], candidate["filename"],
                      original["package"]["filename"] if original else ""))
        if original:
            expected.update(original["assets"])
    metadata = root / "archive-state.txt"
    observed, metadata_seal = file_content(metadata, 16 * 1024)
    expected_metadata = ("\n".join(lines) + "\n").encode()
    require(observed == {"size": len(expected_metadata),
                         "sha256": hashlib.sha256(expected_metadata).hexdigest()},
            "Assembly displacement metadata mismatch")
    seals = {metadata: metadata_seal}
    stage = root / "archive-output"
    if not expected and not os.path.lexists(stage):
        return seals
    require({path.name for path in directory(stage).iterdir()} == set(expected),
            "Unexpected or missing archive staging files")
    for name, original in expected.items():
        observed, seals[stage / name] = file_content(stage / name, original["size"])
        require(observed == content(original), f"Archive bytes differ from original asset: {name}")
    return seals


def assemble_intent(root, state, verify=verify_databases):
    """Bind the complete signed successor and the exact authorized live operation order."""
    authority = state["displacement"]
    archive_seals = archive_files(root, authority)
    candidates = state["candidates"]
    package_records = {**state["live"], **candidates}
    files = {item["filename"] for item in package_records.values()}
    names = files | {name + ".sig" for name in files} | METADATA
    output = directory(root / "repo-output")
    require({path.name for path in output.iterdir()} == names, "Unexpected assembled membership")

    records, seals = {}, {}
    for name in sorted(names):
        maximum = 1024**2 if name.endswith(".sig") or name in {KEY, "SHA256SUMS"} else 512 * 1024**2
        records[name], seals[output / name] = file_content(output / name, maximum)

    intent = transition_intent(state, records)
    observed = {"assets": records}
    inventory(observed)
    verify_support_files(root, output, observed)
    require(package_index(verify(output)) == package_records, "Invalid signed successor membership")

    return intent, {**seals, **archive_seals}


def verify_seals(root, seals):
    for dirname in ("repo-output", "archive-output"):
        stage = root / dirname
        expected = {path.name for path in seals if path.parent == stage}
        if expected or os.path.lexists(stage):
            require({path.name for path in directory(stage).iterdir()} == expected,
                    f"Publication staging inventory changed: {dirname}")
    require(all(identity(path.lstat()) == sealed for path, sealed in seals.items()),
            "Publication staging file identity changed after verification")


def refresh_authority(boundary):
    return json.loads(subprocess.check_output(
        [sys.executable, "-I", "-B", str(PIPELINE / "authorize-protected-release.py"), boundary],
        timeout=600,
    ), object_pairs_hook=unique_object)


def verify_archive_evidence(receipt, intent, package, pair, fingerprint, read_pair, *, verify_bytes=True):
    filename = pair["package"]["filename"]
    observed = read_pair(package, filename, pair["assets"], fingerprint, verify_bytes=verify_bytes)
    require(canonical_json(receipt) ==
            canonical_json(archive_evidence(intent, package, pair, observed)),
            "Archived pair evidence does not match observed exact identities")


def publish(root, env, *, refresh=refresh_authority, read=snapshot, verify=verify_databases,
            history=None, recovery=None):
    require(env.get("GH_REPO") == REPOSITORY and env.get("RELEASE_TAG") == TAG
            and env.get("REPO_NAME") == "t4t3z0r" and env.get("GH_TOKEN"),
            "Protected rolling repository and workflow token required")
    require(not {"ARCH_REPO_SIGNING_KEY", "ARCH_REPO_SIGNING_PASSPHRASE"} & env.keys(),
            "Signing credentials must not reach publication")
    fingerprint = env.get("SIGNING_SUBKEY", "")
    require(re.fullmatch(r"[A-Fa-f0-9]{40}", fingerprint), "Full signing fingerprint required")
    state = anchored_prepared(root, env)
    require(state["authorization"]["signing_subkey"] == fingerprint.upper(),
            "Signing fingerprint differs from prepared authority")
    authority = state["displacement"]
    pairs = displaced(authority)
    if history is None:
        history = runpy.run_path(str(PIPELINE / "publish-history.py"))
    recovery = RecoveryStore() if recovery is None else recovery
    recovery_snapshot = recovery.require_idle()
    require(recovery_snapshot["repository"] == state["snapshot"]["repository"]
            and recovery_snapshot["release_id"] != state["snapshot"]["release_id"],
            "Recovery destination conflicts with the rolling release")
    intent, seals = assemble_intent(root, state, verify)
    evidence = {}

    def fresh(boundary="selection"):
        current = dict(refresh(boundary))
        if boundary == "mutation":
            require(current.pop("live_predecessor") == authority["predecessor_sha256"],
                    "Authorized predecessor digest changed")
        require(binding(current) == state["authorization"], "Protected release authority changed")
        verify_seals(root, seals)
        for package in pairs:
            count = state["authorization"]["retention"][package]
            require(count > 0, f"Durable preservation unavailable at zero retention: {package}")
            require(history["retention_count"](package) == count, f"Retention policy changed: {package}")

    def archive_guard():
        fresh()
        check_snapshot(state["snapshot"], read)

    def recovery_idle():
        check_snapshot(recovery_snapshot, recovery.read)

    def check_archives(*, verify_bytes):
        for package, pair in pairs.items():
            verify_archive_evidence(evidence[package], intent, package, pair, fingerprint,
                                    history["read_preserved_pair"], verify_bytes=verify_bytes)

    # All inputs and applicable retention policies must pass before any archival.
    fresh("mutation")
    check_snapshot(state["snapshot"], read)
    for package, pair in pairs.items():
        archived = history["archive_pair"](
            package, pair["package"]["filename"], pair["assets"], fingerprint,
            root / "archive-output", repository=intent["repository"],
            rolling_release_id=intent["release_id"], before_mutation=archive_guard,
            recovery_guard=recovery_idle,
        )
        evidence[package] = archive_evidence(intent, package, pair, archived)

    # Archival can outlive approval. Verify the original predecessor and
    # current selection before writing any recovery assets.
    fresh("mutation")
    check_snapshot(state["snapshot"], read)
    return recovery.prepare(
        recovery_snapshot, state, intent, evidence, root / STAGING / "assets",
        before_mutation=archive_guard, verify_archives=check_archives,
    )


def main():
    try:
        result = publish(Path.cwd(), os.environ)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Protected release refused at mutation: {exc}") from None
    raise SystemExit(f'Recovery prepared for {result["transaction"]}; rolling publication held for W03-C/D')


if __name__ == "__main__":
    main()
