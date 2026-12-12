"""Verified live predecessor and ordinary publication eligibility."""

import hashlib
import json
import os
import re
import resource
import runpy
import subprocess
import sys
from pathlib import Path

PIPELINE = Path(__file__).resolve().parent
sys.path.insert(0, str(PIPELINE))
from native_package_version import compare_versions, filename_version
from package_release_contract import OUTPUT_CONTRACTS, output_contract, validate_output_names
from package_transport import directory, read_small, transfer, unique_object, write_new
from release_approval_policy import REPOSITORY
from release_asset_snapshot import read_snapshot

TAG = "arch-repo"
PACKAGE_SUFFIX = ".pkg.tar.zst"
KEY = "t4t3z0r-package-signing.asc"
METADATA = {KEY, "SHA256SUMS", "t4t3z0r.db", "t4t3z0r.db.sig",
            "t4t3z0r.files", "t4t3z0r.files.sig"}
# Publish the main database payload last.
METADATA_ORDER = ("SHA256SUMS", "t4t3z0r.files.sig", "t4t3z0r.files",
                  "t4t3z0r.db.sig", "t4t3z0r.db")
STAGING = "live-predecessor"
MAX_RECEIPT = 4 * 1024**2
AUTHORITY_ENV = "W02_PREPARED_SHA256"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest_json(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def snapshot():
    def get(*args):
        return subprocess.check_output(args, text=True, timeout=60)

    return read_snapshot(get, REPOSITORY, TAG, rolling=True)


def check_snapshot(expected, read=snapshot):
    require(read() == expected and read() == expected,
            "Live predecessor release or asset identity changed")


def inventory(snapshot_record):
    assets = snapshot_record["assets"]
    packages = {name for name in assets if name.endswith(PACKAGE_SUFFIX)}
    require(len(packages) <= 4096 and
            set(assets) == METADATA | packages | {name + ".sig" for name in packages},
            "Incomplete or unexpected live repository asset inventory")
    require(all(record["size"] <= 512 * 1024**2 for record in assets.values())
            and sum(record["size"] for record in assets.values()) <= 8 * 1024**3,
            "Live repository download exceeds size policy")
    require(all(assets[name]["size"] <= 1024**2 for name in assets
                if name.endswith(".sig") or name in {KEY, "SHA256SUMS"}),
            "Live signature or support file exceeds size policy")
    return packages


def download_asset(name, record, destination, *, repository=REPOSITORY):
    maximum = record["size"]

    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (maximum + 1, maximum + 1))

    with (destination / name).open("xb") as output:
        subprocess.run(
            ["gh", "api", "--method", "GET", "-H", "Accept: application/octet-stream",
             f"repos/{repository}/releases/assets/{record['id']}"],
            stdin=subprocess.DEVNULL, stdout=output, check=True, timeout=300,
            preexec_fn=limit_output,
        )


def verify_file(path, record):
    transfer(path, None, record["sha256"], record["size"])


def verify_support_files(root, assets, snapshot_record):
    with (root / "arch/keys" / KEY).open("rb") as source:
        trusted_key = source.read(1024**2 + 1)
    require(read_small(assets / KEY, 1024**2) == trusted_key,
            "Live verification key differs from the trusted repository key")
    observed = {}
    for line in read_small(assets / "SHA256SUMS", 1024**2).decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._+-]+)", line)
        require(match is not None and match[2] not in observed,
                "Invalid live checksum manifest")
        observed[match[2]] = match[1]
    require(observed == {name: value["sha256"] for name, value in snapshot_record["assets"].items()
                         if name != "SHA256SUMS"},
            "Live checksum manifest disagrees with release asset digests")


def verify_databases(assets):
    output = subprocess.check_output(
        ["bash", str(PIPELINE / "verify-live-repository.sh"), str(assets)],
        text=True, timeout=1800,
    )
    return json.loads(output, object_pairs_hook=unique_object)


def package_index(records):
    result = {}
    require(isinstance(records, list), "Missing package metadata inventory")
    for record in records:
        require(isinstance(record, dict) and set(record) ==
                {"name", "version", "architecture", "filename"}, "Invalid package record")
        name, version, architecture, filename = (
            record[key] for key in ("name", "version", "architecture", "filename"))
        require(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9-]*", name)
                and name not in result and architecture in {"x86_64", "any"},
                "Invalid or duplicate package identity")
        require(filename == f"{name}-{filename_version(version)}-{architecture}{PACKAGE_SUFFIX}",
                "Package filename disagrees with full native metadata")
        result[name] = record
    return result


def family_members(family, packages):
    contract = output_contract(family)
    return {name: packages[name] for name in (*contract.required, *contract.optional)
            if name in packages}


def validate_family(family, members):
    contract = validate_output_names(family, members)
    require(all(item["architecture"] == contract.architecture for item in members.values()),
            f"Unexpected architecture in {family} family")
    require(len({item["version"] for item in members.values()}) == 1,
            f"Mixed native versions in {family} family")


def validate_live_families(packages):
    known = set()
    for family in OUTPUT_CONTRACTS:
        members = family_members(family, packages)
        if members:
            validate_family(family, members)
            known.update(members)
    require(known == set(packages), "Live repository contains unregistered package identities")


def eligible(family, live, candidates, *, explicit, compare=compare_versions):
    validate_family(family, candidates)
    predecessor = family_members(family, live)
    if not predecessor:
        require(explicit is True, f"First publication of {family} requires explicit owner acceptance")
        version = candidates[family]["version"]
        order = compare(version, version)
        require(type(order) is int and order == 0, "Invalid native comparison result")
    else:
        validate_family(family, predecessor)
    for name, old in predecessor.items():
        require(name in candidates, f"Missing existing optional output: {name}")
        new = candidates[name]["version"]
        order = compare(new, old["version"])
        require(type(order) is int and order in (-1, 0, 1), "Invalid native comparison result")
        require(order > 0, f"Ordinary publication requires advancement: {name} {new} <= {old['version']}")
    return predecessor


def collect(root, destination, *, expected_digest=None, read=snapshot,
            download=download_asset, verify=verify_databases):
    current = read()
    if expected_digest is not None:
        require(digest_json(current) == expected_digest, "Observed live inventory has changed")
    packages = inventory(current)
    assets = destination / "assets"
    assets.mkdir(mode=0o700)
    for name, record in current["assets"].items():
        download(name, record, assets)
        verify_file(assets / name, record)
    require({path.name for path in assets.iterdir()} == set(current["assets"]),
            "Downloaded repository inventory is inconsistent")
    verify_support_files(root, assets, current)
    live = package_index(verify(assets))
    require({record["filename"] for record in live.values()} == packages,
            "Verified database inventory differs from the live snapshot")
    validate_live_families(live)
    check_snapshot(current, read)
    return current, live


def inspect_candidates(staged, files):
    read_pkginfo = runpy.run_path(str(PIPELINE / "validate-repository-databases.py"))["read_pkginfo"]
    records = []
    for item in files:
        path = staged / item["filename"]
        verify_file(path, item)
        raw = subprocess.check_output([
            "bash", "-ec", 'source "$1"; inspect_package_metadata "$2"', "_",
            str(PIPELINE / "restricted-candidate-inspection.sh"), str(path),
        ], timeout=320)
        fields = read_pkginfo(raw)
        records.append({
            "filename": path.name, "name": fields["pkgname"][0],
            "version": fields["pkgver"][0], "architecture": fields["arch"][0],
        })
    return package_index(records)


def binding(auth):
    # Main can advance without changing selection, approval, or inputs.
    return {key: value for key, value in auth.items() if key != "main"}


def enforce(state, compare):
    auth = state["authorization"]
    require(auth["operation"] == "ordinary", "Unsupported publication operation")
    return eligible(auth["package"], state["live"], state["candidates"],
                    explicit=auth["acceptance"]["mode"] == "explicit", compare=compare)


def displacement_authority(state, predecessor, *, repository=REPOSITORY):
    auth = state["authorization"]
    current = state["snapshot"]
    assets = current["assets"]
    require(current["repository"] == auth["repository"] == repository
            and current["release"] == TAG and type(current["release_id"]) is int
            and current["release_id"] > 0, "Unexpected rolling release identity")
    require(len({record["id"] for record in assets.values()}) == len(assets),
            "Duplicate predecessor asset identity")
    require(all(index == package_index(list(index.values()))
                for index in (state["live"], state["candidates"])),
            "Inconsistent verified package index")
    old_files = inventory(current)
    require(old_files == {item["filename"] for item in state["live"].values()},
            "Prepared package membership disagrees with the predecessor")
    validate_live_families(state["live"])
    candidates = {item["filename"]: item for item in state["candidates"].values()}
    require(len(candidates) == len(state["candidates"])
            and set(candidates) == {item["filename"] for item in auth["files"]}
            and len(candidates) == len(auth["files"]), "Invalid candidate membership")

    outputs = []
    for item in auth["files"]:
        name = item["filename"]
        require(name not in assets and name + ".sig" not in assets,
                f"Candidate asset already exists: {name}")
        candidate = candidates[name]
        old = predecessor.get(candidate["name"])
        pair = None
        if old is not None:
            pair = {"package": old, "assets": {
                filename: assets[filename]
                for filename in (old["filename"], old["filename"] + ".sig")
            }}
        outputs.append({
            "kind": "replacement" if pair else "new",
            "candidate": candidate, "transport": item, "original": pair,
        })
    return {
        "schema": 1, "operation": auth["operation"],
        "repository": repository, "release": TAG, "release_id": current["release_id"],
        "predecessor_sha256": digest_json(current),
        "protected_authorization_sha256": digest_json(auth),
        "publication": "replacement" if predecessor else "first",
        "outputs": outputs,
        "metadata_replacements": {name: assets[name] for name in sorted(METADATA - {KEY})},
    }


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def content(record):
    return {key: record[key] for key in ("size", "sha256")}


def displaced(authority):
    return {item["candidate"]["name"]: item["original"] for item in authority["outputs"]
            if item["original"] is not None}


def transition_intent(state, records):
    authority = state["displacement"]
    original = state["snapshot"]["assets"]
    uploads = []
    for item in authority["outputs"]:
        filename = item["candidate"]["filename"]
        require(records[filename] == content(item["transport"]), "Candidate transport bytes changed")
        uploads.extend((filename, filename + ".sig"))

    preserved = {name: original[name] for name in records.keys() - set(uploads) - set(METADATA_ORDER)}
    require(all(records[name] == content(record) for name, record in preserved.items()),
            "Preserved package, signature or pinned key changed")
    return {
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


def prepare(root, auth, refresh, *, read=snapshot, collect_live=collect,
            inspect=inspect_candidates, compare=compare_versions):
    stage = root / STAGING
    stage.mkdir(mode=0o700)
    candidates = inspect(root / "package-output", auth["files"])
    current, live = collect_live(root, stage, read=read)
    state = {"schema": 1, "authorization": binding(auth), "snapshot": current,
             "live": live, "candidates": candidates}
    state["displacement"] = displacement_authority(state, enforce(state, compare))
    require(binding(refresh()) == state["authorization"],
            "Release authority changed during live verification")
    check_snapshot(current, read)
    payload = canonical_json(state)
    require(len(payload) <= MAX_RECEIPT, "Prepared authority exceeds size policy")
    write_new(stage / "state.json", payload)
    return digest_json(current)


def prepared_bytes(root):
    stage = directory(root / STAGING)
    return read_small(stage / "state.json", MAX_RECEIPT)


def prepared(root, *, expected_digest=None):
    payload = prepared_bytes(root)
    if expected_digest is not None:
        require(hashlib.sha256(payload).hexdigest() == expected_digest,
                "Prepared displacement authority changed")
    state = json.loads(payload, object_pairs_hook=unique_object)
    require(set(state) == {"schema", "authorization", "snapshot", "live", "candidates",
                           "displacement"}
            and type(state["schema"]) is int and state["schema"] == 1
            and payload == canonical_json(state), "Invalid prepared authority schema")
    require(state["displacement"] == displacement_authority(
        state, family_members(state["authorization"]["package"], state["live"])),
        "Prepared displacement disagrees with verified identities")
    return state


def anchored_prepared(root, env):
    digest = env.get(AUTHORITY_ENV, "")
    require(re.fullmatch(r"[0-9a-f]{64}", digest), "Missing prepared displacement authority")
    return prepared(root, expected_digest=digest)


def signing_inputs(root, env):
    state = anchored_prepared(root, env)
    auth = state["authorization"]
    require(auth["repository"] == REPOSITORY and auth["package"] == env.get("PACKAGE_NAME")
            and str(auth["run"]) == env.get("GITHUB_RUN_ID")
            and str(auth["execution_attempt"]) == env.get("GITHUB_RUN_ATTEMPT")
            and auth["signing_subkey"] == env.get("SIGNING_SUBKEY", "").upper()
            and auth["manifest_sha256"] == env.get("TRANSPORT_DIGEST"),
            "Pre-signing eligibility belongs to a different candidate")
    require([env.get("PACKAGE_FILE"), *env.get("ADDITIONAL_PACKAGE_FILES", "").split()]
            == [item["filename"] for item in auth["files"]],
            "Signing input names differ from the verified candidate")
    assets = directory(root / STAGING / "assets")
    require({path.name for path in assets.iterdir()} == set(state["snapshot"]["assets"]),
            "Staged predecessor membership changed before signing")
    for name, record in state["snapshot"]["assets"].items():
        if name.endswith((PACKAGE_SUFFIX, PACKAGE_SUFFIX + ".sig")):
            verify_file(assets / name, record)
    staged = directory(root / "package-output")
    require({path.name for path in staged.iterdir()} == {item["filename"] for item in auth["files"]},
            "Staged candidate membership changed before signing")
    for item in auth["files"]:
        verify_file(staged / item["filename"], item)


def recheck(root, auth, *, read=snapshot, compare=compare_versions):
    state = prepared(root)
    require(state["authorization"] == binding(auth), "Release authorization changed after preflight")
    predecessor = enforce(state, compare)
    current = state["snapshot"]
    unrelated = {item["filename"] for name, item in state["live"].items() if name not in predecessor}
    replacements = {item["filename"] for item in state["candidates"].values()}
    expected = unrelated | replacements
    output = directory(root / "repo-output")
    require({entry.name for entry in output.iterdir()} ==
            expected | {name + ".sig" for name in expected} | METADATA,
            "Assembled repository changed package membership")
    for name in unrelated:
        for filename in (name, name + ".sig"):
            verify_file(output / filename, current["assets"][filename])
    check_snapshot(current, read)
    return digest_json(current)


if __name__ == "__main__":
    try:
        root = Path.cwd()
        if sys.argv[1:] == ["signing-inputs"]:
            signing_inputs(root, os.environ)
        else:
            raise ValueError("Expected signing-inputs")
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, AttributeError) as error:
        raise SystemExit(f"Live predecessor check refused: {error}") from None
