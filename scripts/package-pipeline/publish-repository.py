"""Execute the ordinary, in-memory W02-D publication transition."""

import hashlib
import json
import os
import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

PIPELINE = Path(__file__).resolve().parent
sys.path.insert(0, str(PIPELINE))

from exact_release_assets import ReleaseAssets, file_content
from live_publication import (
    KEY, METADATA, REPOSITORY, TAG, anchored_prepared, binding, canonical_json,
    digest_json, download_asset, inventory, package_index, require, snapshot,
    verify_databases, verify_file, verify_support_files,
)
from package_transport import directory, identity, unique_object

# Publish the main database payload last. Each metadata asset has its own
# delete and upload because GitHub cannot replace the group atomically.
METADATA_ORDER = ("SHA256SUMS", "t4t3z0r.files.sig", "t4t3z0r.files",
                  "t4t3z0r.db.sig", "t4t3z0r.db")


def displaced(authority):
    return {item["candidate"]["name"]: item["original"] for item in authority["outputs"]
            if item["original"] is not None}


def content(record):
    return {key: record[key] for key in ("size", "sha256")}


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

    original = state["snapshot"]["assets"]
    uploads = []
    for item in authority["outputs"]:
        filename = item["candidate"]["filename"]
        require(records[filename] == content(item["transport"]), "Candidate transport bytes changed")
        uploads.extend((filename, filename + ".sig"))

    preserved = {name: original[name] for name in names - set(uploads) - set(METADATA_ORDER)}
    require(all(records[name] == content(record) for name, record in preserved.items()),
            "Preserved package, signature or pinned key changed")
    observed = {"assets": records}
    inventory(observed)
    verify_support_files(root, output, observed)
    require(package_index(verify(output)) == package_records, "Invalid signed successor membership")

    intent = {
        "schema": 1, "authority_sha256": digest_json(authority),
        **{key: authority[key] for key in ("repository", "release", "release_id")},
        "successor": records, "preserved": preserved,
        "operations": [
            *({"action": "upload", "name": name} for name in uploads),
            *(operation for name in METADATA_ORDER for operation in (
                {"action": "replace-metadata", "name": name,
                 "original": authority["metadata_replacements"][name]},
                {"action": "upload", "name": name},
            )),
            *({"action": "displace", "name": name, "package": package,
               "original": pair["assets"][name]}
              for package, pair in displaced(authority).items()
              for name in (pair["package"]["filename"], pair["package"]["filename"] + ".sig")),
        ],
    }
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


def archive_evidence(intent, package, pair, historical):
    return {"schema": 1, "intent_sha256": digest_json(intent), "package": package,
            "original_sha256": digest_json(pair), "historical": historical}


def verify_archive_evidence(receipt, intent, package, pair, fingerprint, read_pair, *, verify_bytes=True):
    filename = pair["package"]["filename"]
    observed = read_pair(package, filename, pair["assets"], fingerprint, verify_bytes=verify_bytes)
    require(observed["repository"] == REPOSITORY and observed["release"] == "arch-history-" + package
            and type(observed["release_id"]) is int and observed["release_id"] > 0
            and observed["release_id"] != intent["release_id"],
            "Unexpected historical repository or release identity")
    predecessor_ids = {item["id"] for item in intent["preserved"].values()} | {
        op["original"]["id"] for op in intent["operations"] if "original" in op
    }
    archived = observed["assets"]
    require({name: content(record) for name, record in archived.items()} ==
            {name: content(record) for name, record in pair["assets"].items()}
            and predecessor_ids.isdisjoint(record["id"] for record in archived.values()),
            "Archived assets do not independently preserve the exact original bytes")
    require(canonical_json(receipt) ==
            canonical_json(archive_evidence(intent, package, pair, observed)),
            "Archived pair evidence does not match observed exact identities")


def verify_installed_metadata(rolling, successor, fingerprint, verify_signature):
    rolling.check()
    with tempfile.TemporaryDirectory() as temporary:
        target = Path(temporary)
        for name in METADATA:
            record = rolling.expected["assets"].get(name)
            require(record is not None and content(record) == successor[name],
                    f"Unexpected installed metadata: {name}")
            download_asset(name, record, target)
            verify_file(target / name, record)
        for name in ("t4t3z0r.db", "t4t3z0r.files"):
            verify_signature(target / name, target / (name + ".sig"), fingerprint)
    rolling.check()


def publish(root, env, *, refresh=refresh_authority, read=snapshot, verify=verify_databases,
            history=None):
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
    intent, seals = assemble_intent(root, state, verify)
    rolling = ReleaseAssets(read, state["snapshot"], deletions={
        op["name"]: op["original"] for op in intent["operations"] if "original" in op
    })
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
        rolling.check()

    def check_evidence(package, *, verify_bytes=True):
        verify_archive_evidence(evidence[package], intent, package, pairs[package], fingerprint,
                                history["read_preserved_pair"], verify_bytes=verify_bytes)

    def live_guard():
        fresh()
        for package in pairs:
            check_evidence(package, verify_bytes=False)

    # All inputs and applicable retention policies must pass before any archival.
    fresh("mutation")
    rolling.check()
    for package, pair in pairs.items():
        archived = history["archive_pair"](
            package, pair["package"]["filename"], pair["assets"], fingerprint,
            root / "archive-output", repository=intent["repository"],
            rolling_release_id=intent["release_id"], before_mutation=archive_guard,
        )
        evidence[package] = archive_evidence(intent, package, pair, archived)

    for package in pairs:
        check_evidence(package)
    # Archival can outlive selection approval. The original predecessor must
    # still match here. Later checks use the evolving expected inventory.
    fresh("mutation")
    rolling.check()

    metadata_verified = False
    for operation in intent["operations"]:
        action, name = operation["action"], operation["name"]
        if action == "upload":
            rolling.add(root / "repo-output" / name, intent["successor"][name], before_mutation=live_guard)
        elif action == "replace-metadata":
            rolling.remove(name, operation["original"], before_mutation=live_guard)
        elif action == "displace":
            if not metadata_verified:
                verify_installed_metadata(rolling, intent["successor"], fingerprint,
                                          history["verify_downloaded_pair"])
                metadata_verified = True

            def displacement_guard():
                check_evidence(operation["package"])
                live_guard()

            rolling.remove(name, operation["original"], before_mutation=displacement_guard)
        else:
            raise ValueError("Unsupported publication operation")

    final = rolling.expected["assets"]
    require({name: content(record) for name, record in final.items()} == intent["successor"]
            and all(final.get(name) == record for name, record in intent["preserved"].items()),
            "Final successor inventory mismatch")
    verify_installed_metadata(rolling, intent["successor"], fingerprint, history["verify_downloaded_pair"])

    for package, pair in pairs.items():
        def pruning_guard():
            live_guard()
            rolling.check()

        check_evidence(package)
        pruning_guard()
        try:
            result = history["prune_verified_history"](
                package, fingerprint, pair["package"]["filename"], before_mutation=pruning_guard,
                preserved=evidence[package]["historical"],
            )
            require(result["state"] in ("complete", "within_limit"), "Historical pruning unconfirmed")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ValueError(f"Live successor verified; historical pruning failed for {package}: {error}") from None
    rolling.check()
    return {"schema": 1, "intent_sha256": digest_json(intent), "archive_evidence": evidence,
            "successor_snapshot_sha256": digest_json(rolling.expected)}


def main():
    try:
        result = publish(Path.cwd(), os.environ)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Protected release refused at mutation: {exc}") from None


if __name__ == "__main__":
    main()
