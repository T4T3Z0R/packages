"""Durable preparation and fail-closed discovery for rolling publication."""

import hashlib
import json
import re
import resource
import subprocess
import tempfile
from pathlib import Path

from candidate_archive import MAX_COMPRESSED_BYTES
from exact_release_assets import ReleaseAssets
from live_publication import (
    MAX_RECEIPT, METADATA_ORDER, TAG, canonical_json, content, digest_json, displaced,
    displacement_authority, download_asset, family_members, inventory, require,
    transition_intent, validate_family, verify_file,
)
from package_release_contract import output_contract, workflow_file
from package_transport import (
    directory, encode_manifest, parse_manifest, read_small, transfer, unique_object, verify_artifact_ids,
)
from protected_workflow import REPOSITORY_ID
from release_approval_policy import REPOSITORY
from release_asset_snapshot import asset_identity, read_snapshot

RECOVERY_TAG = "arch-publication-recovery"
# W19 provisions and pins the destination under the protected writer boundary.
RECOVERY_RELEASE_ID = None
MAX_ASSETS = 1000  # GitHub release asset count limit.
MAX_STORAGE_BYTES = 8 * 1024**3  # Same aggregate budget as W02 predecessor intake.
TOKEN = re.compile(r"[0-9a-f]{64}")
ASSET_NAME = re.compile(r"w03-([0-9a-f]{64})-(.+)")
RECORDS = ("preparing.json", "prepared.json", "terminal.json")
TRANSACTION_DOMAIN = b"packages/rolling-publication-recovery/v1\0"


def valid_id(value):
    return type(value) is int and 0 < value < 2**63


def fields(value, names):
    require(type(value) is dict and value.keys() == set(names.split()),
            "Unexpected recovery record fields")


def transaction_id(intent):
    return hashlib.sha256(TRANSACTION_DOMAIN + canonical_json(intent)).hexdigest()


def name_for(transaction, suffix):
    return f"w03-{transaction}-{suffix}"


def validate_content(record, maximum=MAX_COMPRESSED_BYTES):
    require(type(record["size"]) is int and 0 < record["size"] <= maximum
            and TOKEN.fullmatch(record["sha256"]), "Invalid recovery content identity")


def asset_records(assets, maximum=MAX_COMPRESSED_BYTES):
    ids = set()
    require(type(assets) is dict and len(assets) <= MAX_ASSETS, "Invalid recorded asset inventory")
    for name, record in assets.items():
        fields(record, "id size sha256 state updated_at")
        validate_content(record, maximum)
        asset_identity({**record, "name": name, "digest": "sha256:" + record["sha256"]})
        require(valid_id(record["id"]) and record["id"] not in ids, "Duplicate or invalid recorded asset ID")
        ids.add(record["id"])
    return ids


def release_identity(snapshot):
    return {key: snapshot[key] for key in ("repository", "release", "release_id")}


def validate_rolling(snapshot, repository):
    fields(snapshot, "repository release release_id assets")
    require(snapshot["repository"] == repository and snapshot["release"] == TAG
            and valid_id(snapshot["release_id"]), "Invalid recorded rolling release")
    asset_records(snapshot["assets"])
    inventory(snapshot)


def validate_origin(auth, repository):
    fields(auth, "operation repository package workflow workflow_id job_id source revision fingerprint "
                 "policy_fingerprint acceptance environment_id run producer_attempt execution_attempt "
                 "artifacts version manifest_sha256 signing_subkey files retention")
    require(auth["operation"] == "ordinary" and auth["repository"] == repository
            and auth["workflow"] == workflow_file(auth["package"])
            and all(valid_id(auth[key]) for key in ("workflow_id", "job_id", "run", "environment_id"))
            and all(type(auth[key]) is int and auth[key] == 1
                    for key in ("producer_attempt", "execution_attempt"))
            and all(TOKEN.fullmatch(auth[key]) for key in
                    ("fingerprint", "policy_fingerprint", "manifest_sha256"))
            and re.fullmatch(r"[0-9a-f]{40}", auth["revision"])
            and re.fullmatch(r"[0-9A-F]{40}", auth["signing_subkey"])
            and re.fullmatch(r"[A-Za-z0-9._+-]{1,100}", auth["source"]),
            "Invalid recovery publication origin")
    acceptance = auth["acceptance"]
    fields(acceptance, "mode issue approval_event merge")
    require(acceptance["mode"] in ("explicit", "source-selection")
            and re.fullmatch(r"[0-9a-f]{40}", acceptance["merge"])
            and ((valid_id(acceptance["issue"]) and valid_id(acceptance["approval_event"]))
                 or (acceptance["mode"] == "explicit" and
                     acceptance["issue"] is None and acceptance["approval_event"] is None)),
            "Invalid recovery acceptance evidence")
    run, attempt = str(auth["run"]), str(auth["producer_attempt"])
    payload = encode_manifest({"schema": 1, "family": auth["package"], "version": auth["version"],
                               "run": run, "attempt": attempt, "files": auth["files"]})
    require(hashlib.sha256(payload).hexdigest() == auth["manifest_sha256"],
            "Recovery candidate manifest identity mismatch")
    manifest = parse_manifest(payload, auth["package"], auth["version"], run, attempt)
    require(verify_artifact_ids(",".join(auth["artifacts"]), len(manifest["files"])) == auth["artifacts"],
            "Invalid recovery candidate artifact identities")


def validate_intent(intent, repository_id, recovery):
    fields(intent, "repository_id recovery authorization predecessor packages candidates transition")
    require(type(intent["repository_id"]) is int and intent["repository_id"] == repository_id
            and intent["recovery"] == recovery and valid_id(intent["recovery"]["release_id"]),
            "Recovery destination identity mismatch")
    auth, old, transition = (intent[key] for key in ("authorization", "predecessor", "transition"))
    validate_origin(auth, recovery["repository"])
    validate_rolling(old, recovery["repository"])
    require(old["release_id"] != recovery["release_id"], "Recovery destination is the rolling release")
    candidates = intent["candidates"]
    validate_family(auth["package"], candidates)
    contract = output_contract(auth["package"])
    require(all(item["version"] == auth["version"] for item in candidates.values())
            and candidates.keys() <= auth["retention"].keys() <= set((*contract.required, *contract.optional))
            and all(type(count) is int and count >= 0 for count in auth["retention"].values()),
            "Recovery candidate membership or retention mismatch")
    state = {"authorization": auth, "snapshot": old, "live": intent["packages"], "candidates": candidates}
    originals = family_members(auth["package"], state["live"])
    require(originals.keys() <= candidates.keys()
            and (originals or auth["acceptance"]["mode"] == "explicit")
            and all(auth["retention"][package] > 0 for package in originals),
            "Invalid recovery predecessor family authority")
    state["displacement"] = displacement_authority(state, originals, repository=recovery["repository"])
    successor = transition["successor"]
    for record in successor.values():
        fields(record, "size sha256")
        validate_content(record)
    require(inventory({"assets": successor}) ==
            {item["filename"] for item in {**state["live"], **candidates}.values()},
            "Recovery successor membership mismatch")
    require(canonical_json(transition) == canonical_json(transition_intent(state, successor)),
            "Recovery transition disagrees with exact displacement authority")
    return displaced(state["displacement"])


def archive_evidence(intent, package, original, historical):
    return {"schema": 1, "intent_sha256": digest_json(intent), "package": package,
            "original_sha256": digest_json(original), "historical": historical}


def validate_archives(intent, archives, pairs):
    require(archives.keys() == pairs.keys(), "Incomplete recovery archive evidence")
    predecessor = intent["predecessor"]
    seen = {record["id"] for record in predecessor["assets"].values()}
    releases = {predecessor["release_id"], intent["recovery"]["release_id"]}
    for package, pair in pairs.items():
        receipt = archives[package]
        historical = receipt["historical"]
        fields(historical, "repository release release_id assets")
        require(historical["repository"] == predecessor["repository"]
                and historical["release"] == "arch-history-" + package
                and valid_id(historical["release_id"]) and historical["release_id"] not in releases,
                "Invalid recovery archive release identity")
        assets = historical["assets"]
        ids = asset_records(assets)
        require(seen.isdisjoint(ids)
                and {name: content(record) for name, record in assets.items()} ==
                {name: content(record) for name, record in pair["assets"].items()}
                and canonical_json(receipt) == canonical_json(
                    archive_evidence(intent["transition"], package, pair, historical)),
                "Invalid recovery archive pair identity")
        seen.update(ids)
        releases.add(historical["release_id"])
    return seen


def bounded_api(*args):
    # Bound GitHub CLI output before parsing paginated inventory. Scope flags
    # and endpoints come from the checked-in identity and shared snapshot reader.
    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_RECEIPT + 1, MAX_RECEIPT + 1))

    with tempfile.TemporaryFile() as output:
        subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output, check=True,
                       timeout=60, preexec_fn=limit_output)
        output.seek(0)
        response = output.read(MAX_RECEIPT + 1)
    require(len(response) <= MAX_RECEIPT, "Oversized recovery inventory response")
    return response


class RecoveryStore:
    def __init__(self, repository=REPOSITORY, repository_id=REPOSITORY_ID,
                 release_id=RECOVERY_RELEASE_ID, *, run=bounded_api):
        self.repository = repository
        self.repository_id = repository_id
        self.release_id = release_id
        self.run = run

    def read(self):
        require(valid_id(self.repository_id) and valid_id(self.release_id),
                "Trusted recovery destination has not been provisioned")
        require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.repository),
                "Invalid trusted recovery repository name")
        repo = json.loads(self.run("gh", "api", f"repos/{self.repository}"), object_pairs_hook=unique_object)
        require(type(repo) is dict and repo.get("full_name") == self.repository
                and valid_id(repo.get("id")) and repo["id"] == self.repository_id,
                "Unexpected recovery repository identity")
        current = read_snapshot(self.run, self.repository, RECOVERY_TAG, expected_id=self.release_id,
                                require_release_url=True, max_assets=MAX_ASSETS)
        require(sum(record["size"] for record in current["assets"].values()) <= MAX_STORAGE_BYTES,
                "Recovery release storage exceeds policy")
        return current

    def read_record(self, name, record):
        validate_content(record, MAX_RECEIPT)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            download_asset(name, record, path, repository=self.repository)
            verify_file(path / name, record)
            payload = read_small(path / name, MAX_RECEIPT)
        value = json.loads(payload, object_pairs_hook=unique_object)
        require(payload == canonical_json(value), "Noncanonical recovery record")
        require(type(value) is dict and type(value.get("schema")) is int and value["schema"] == 1,
                "Unsupported recovery record schema")
        return value

    def read_transaction(self, transaction, entries, recovery, verify_payloads):
        prefix = name_for(transaction, "")
        preparing = self.read_record(prefix + "preparing.json", entries["preparing.json"])
        fields(preparing, "schema transaction intent")
        intent = preparing["intent"]
        require(preparing["transaction"] == transaction_id(intent) == transaction,
                "Recovery preparation transaction mismatch")
        pairs = validate_intent(intent, self.repository_id, recovery)
        original = intent["predecessor"]["assets"]
        payloads = {name: entries[name] for name in METADATA_ORDER if name in entries}
        ids = {record["id"] for record in entries.values()}
        require(ids.isdisjoint(record["id"] for record in original.values())
                and all(content(original[name]) == content(record) for name, record in payloads.items()),
                "Recovery payload differs from predecessor")
        result = {"state": "preparing", "transaction": transaction, "intent": intent}
        if "prepared.json" not in entries:
            require("terminal.json" not in entries, "Recovery receipt has no prepared record")
            return result

        prepared = self.read_record(prefix + "prepared.json", entries["prepared.json"])
        fields(prepared, "schema transaction preparing payloads archives")
        require(prepared["transaction"] == transaction
                and canonical_json(prepared["preparing"]) == canonical_json(entries["preparing.json"]),
                "Recovery prepared record refers to different preparation")
        seen = validate_archives(intent, prepared["archives"], pairs)
        require(ids.isdisjoint(seen), "Recovery assets reuse predecessor or archive IDs")
        bound = prepared["payloads"]
        require(bound.keys() == set(METADATA_ORDER), "Incomplete recovery payload binding")
        payload_ids = asset_records(bound)
        require(payload_ids.isdisjoint(seen | {entries[key]["id"] for key in RECORDS if key in entries})
                and all(content(original[name]) == content(record) for name, record in bound.items())
                and all(bound[name] == record for name, record in payloads.items()),
                "Recovery payload identity mismatch")
        require(payloads == bound, "Missing required recovery payload")
        result.update(state="pending", prepared=prepared, prepared_asset=entries["prepared.json"])
        if "terminal.json" in entries:
            terminal = self.read_record(prefix + "terminal.json", entries["terminal.json"])
            self.validate_terminal(result, terminal, ids | payload_ids | seen, original)
            # Structural consistency establishes no verified outcome or write authority.
            result["unverified_terminal"] = terminal

        if verify_payloads:
            with tempfile.TemporaryDirectory() as temporary:
                for name, record in bound.items():
                    path = Path(temporary)
                    download_asset(prefix + name, record, path, repository=self.repository)
                    verify_file(path / (prefix + name), record)
        return result

    @staticmethod
    def validate_terminal(result, terminal, used_ids, original):
        fields(terminal, "schema transaction prepared outcome snapshot")
        require(terminal["transaction"] == result["transaction"]
                and canonical_json(terminal["prepared"]) == canonical_json(result["prepared_asset"])
                and terminal["outcome"] in ("published", "restored"), "Invalid recovery terminal receipt")
        intent, final = result["intent"], terminal["snapshot"]
        validate_rolling(final, intent["predecessor"]["repository"])
        require(release_identity(final) == release_identity(intent["predecessor"]),
                "Recovery terminal release identity mismatch")
        preserved = intent["transition"]["preserved"]
        target = (intent["transition"]["successor"] if terminal["outcome"] == "published"
                  else {name: content(record) for name, record in original.items()})
        require({name: content(record) for name, record in final["assets"].items()} == target
                and all(final["assets"].get(name) == record for name, record in preserved.items())
                and all(record["id"] not in used_ids
                        or (original.get(name) == record
                            and (terminal["outcome"] == "restored" or name in preserved))
                        for name, record in final["assets"].items()),
                "Recovery terminal inventory mismatch")

    def inspect(self, *, verify_payloads=False):
        current = self.read()
        transactions = {}
        try:
            for name, record in current["assets"].items():
                match = ASSET_NAME.fullmatch(name)
                require(match and match[2] in (*RECORDS, *METADATA_ORDER), "Unknown recovery asset")
                transactions.setdefault(match[1], {})[match[2]] = record
            active, origins = [], set()
            for transaction, entries in transactions.items():
                state = self.read_transaction(transaction, entries, release_identity(current), verify_payloads)
                auth = state["intent"]["authorization"]
                origin = (auth["run"], auth["execution_attempt"])
                require(origin not in origins, "Conflicting recovery transactions for one execution")
                origins.add(origin)
                active.append(state)
            require(len(active) <= 1, "Competing unresolved recovery transactions")
        except (AttributeError, KeyError, TypeError, RecursionError) as error:
            raise ValueError("Malformed or incomplete recovery record") from error
        require(self.read() == current, "Recovery inventory changed during inspection")
        return current, active[0] if active else None

    def require_idle(self):
        current, active = self.inspect()
        require(active is None, "Unresolved rolling publication recovery")
        return current

    def idle_guard(self):
        """Lazily bind one idle inventory for this protected execution."""
        initial = None

        def check():
            nonlocal initial
            if initial is None:
                initial = self.require_idle()
            else:
                require(self.read() == initial, "Recovery inventory changed after idle admission")

        return check

    def prepare(self, initial, state, transition, archives, source, *, before_mutation, verify_archives):
        require(self.require_idle() == initial, "Recovery inventory changed before preparation")
        intent = {"repository_id": self.repository_id, "recovery": release_identity(initial),
                  "authorization": state["authorization"], "predecessor": state["snapshot"],
                  "packages": state["live"], "candidates": state["candidates"],
                  "transition": transition}
        pairs = validate_intent(intent, self.repository_id, release_identity(initial))
        verify_archives(verify_bytes=False)
        validate_archives(intent, archives, pairs)
        transaction = transaction_id(intent)
        preparing = canonical_json({"schema": 1, "transaction": transaction, "intent": intent})
        original = state["snapshot"]["assets"]
        payloads = {name: original[name] for name in METADATA_ORDER}
        operations = transition["operations"]
        forward_uploads = sum(op["action"] == "upload" for op in operations)
        restoration_uploads = sum("original" in op for op in operations)
        # Every exact original deletion may need one upload to restore it.
        # Reserve both directions, one outstanding operation and one receipt.
        future_records = forward_uploads + restoration_uploads + 2
        preparation_assets = len(payloads) + 2
        # Metadata replacements reuse names. Old and candidate pairs may coexist.
        candidate_assets = forward_uploads - len(payloads)
        require(len(original) + candidate_assets <= MAX_ASSETS
                and len(initial["assets"]) + preparation_assets + future_records <= MAX_ASSETS
                and sum(record["size"] for record in initial["assets"].values())
                + sum(record["size"] for record in payloads.values()) + len(preparing)
                + (future_records + 1) * MAX_RECEIPT <= MAX_STORAGE_BYTES,
                "Insufficient publication recovery capacity")

        source = directory(source)
        for name, record in payloads.items():
            verify_file(source / name, record)
        release = ReleaseAssets(self.read, initial)

        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)

            def add_record(suffix, data):
                name = name_for(transaction, suffix)
                require(0 < len(data) <= MAX_RECEIPT, "Oversized recovery record")
                path = target / name
                path.write_bytes(data)
                release.add(path, {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                            before_mutation=before_mutation)

            add_record("preparing.json", preparing)
            for name in METADATA_ORDER:
                path = target / name_for(transaction, name)
                # Stream into a private name for exact-ID release transport.
                transfer(source / name, path, payloads[name]["sha256"], payloads[name]["size"])
                release.add(path, payloads[name], before_mutation=before_mutation)
            observed = release.expected["assets"]
            add_record("prepared.json", canonical_json({
                "schema": 1, "transaction": transaction,
                "preparing": observed[name_for(transaction, "preparing.json")],
                "payloads": {name: observed[name_for(transaction, name)] for name in METADATA_ORDER},
                "archives": archives,
            }))

        current, record = self.inspect(verify_payloads=True)
        require(current == release.expected and record is not None and record["state"] == "pending"
                and record["transaction"] == transaction, "Durable recovery preparation not confirmed")
        verify_archives(verify_bytes=True)
        before_mutation()
        release.check()
        return record


def require_recovery_idle():
    return RecoveryStore().require_idle()
