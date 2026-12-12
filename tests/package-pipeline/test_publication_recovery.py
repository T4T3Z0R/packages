"""Portable record and mutation tests using the shared publisher's release API fixture."""

import base64
import copy
import hashlib
import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from publication_fixture import (
    API, PIPELINE, RECOVERY_ID, RECOVERY_TAG, REPOSITORY_ID, asset, authorization_evidence, remote_asset,
)

import live_publication as live
from candidate_archive import MAX_COMPRESSED_BYTES
from package_release_contract import OUTPUT_CONTRACTS
from publication_recovery import RecoveryStore, archive_evidence, name_for, transaction_id


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        files = {name: name.encode() for name in sorted(live.METADATA)}
        self.predecessor = {"repository": live.REPOSITORY, "release": live.TAG, "release_id": 40,
                            "assets": {name: asset(data, i)
                                       for i, (name, data) in enumerate(files.items(), 1)}}
        for name, data in files.items():
            (self.root / name).write_bytes(data)
        package = {"name": "broot", "version": "2.0-1", "architecture": "x86_64",
                   "filename": "broot-2.0-1-x86_64.pkg.tar.zst"}
        candidate = package["filename"]
        payload = b"candidate"
        self.successor = {name: {"size": len(name) + 1, "sha256": hashlib.sha256(
            ("+" + name).encode()).hexdigest()} for name in live.METADATA - {live.KEY}}
        transport = {"size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        self.successor.update({candidate: transport, candidate + ".sig": transport,
                               live.KEY: {key: self.predecessor["assets"][live.KEY][key]
                                          for key in ("size", "sha256")}})
        auth = authorization_evidence({
            "operation": "ordinary", "repository": live.REPOSITORY, "package": "broot",
            "signing_subkey": "A" * 40, "run": 604, "execution_attempt": 1,
            "acceptance": {"mode": "explicit"}, "retention": {"broot": 2},
            "files": [{"filename": candidate, **transport}],
        }, "2.0-1")
        self.state = {"schema": 1, "authorization": auth, "snapshot": self.predecessor,
                      "live": {}, "candidates": {"broot": package}}
        self.state["displacement"] = live.displacement_authority(self.state, {})
        self.config = {"release": {
            RECOVERY_TAG: {"id": RECOVERY_ID, "assets": {}},
            live.TAG: {"id": 40, "assets": {name: remote_asset(data, i)
                                            for i, (name, data) in enumerate(files.items(), 1)}},
        }}
        self.api = API(self.root, self.config)
        self.store = RecoveryStore(live.REPOSITORY, REPOSITORY_ID, RECOVERY_ID,
                                   run=lambda *args: self.api.get(args))
        self.assets = self.api.releases[RECOVERY_TAG]["assets"]
        self.original_rolling = copy.deepcopy(self.api.releases[live.TAG])
        self.enterContext(patch.dict(os.environ, {"GH_TOKEN": "offline-fixture"}, clear=True))
        self.enterContext(patch("http.client.HTTPSConnection", self.api.connection))
        self.enterContext(patch("subprocess.run", self.download))

    def download(self, args, **kwargs):
        self.api.download(args, kwargs["stdout"])

    def tearDown(self):
        self.assertEqual(self.api.releases[live.TAG], self.original_rolling)
        self.assertTrue(all(request[:2] == ["POST", RECOVERY_TAG] for request in self.api.operations))

    def prepare(self, before_mutation=lambda: None):
        initial = self.store.require_idle()
        transition = live.transition_intent(self.state, self.successor)
        evidence = {
            name: archive_evidence(transition, name, pair, {
                "repository": live.REPOSITORY, "release": "arch-history-" + name,
                "release_id": 200 + i,
                "assets": {file: {**record, "id": record["id"] + 1000}
                           for file, record in pair["assets"].items()},
            }) for i, (name, pair) in enumerate(live.displaced(self.state["displacement"]).items())
        }
        return self.store.prepare(initial, self.state, transition, evidence, self.root,
                                  before_mutation=before_mutation, verify_archives=lambda **_: None)

    def full_family_replacement(self, *, carry_all=False):
        families = OUTPUT_CONTRACTS if carry_all else {"syncthing": OUTPUT_CONTRACTS["syncthing"]}
        old, new, transport = {}, {}, []
        self.successor = {name: self.successor[name] for name in live.METADATA}
        for family, contract in families.items():
            for name in (*contract.required, *contract.optional):
                filename = f"{name}-1.0-1-{contract.architecture}.pkg.tar.zst"
                predecessor = {"name": name, "version": "1.0-1", "architecture": contract.architecture,
                               "filename": filename}
                old[name] = predecessor
                for member in (filename, filename + ".sig"):
                    record, data = remote_asset(member.encode(), len(self.predecessor["assets"]) + 1)
                    self.predecessor["assets"][member] = record
                    self.api.releases[live.TAG]["assets"][member] = [record, data]
                    if family != "syncthing":
                        self.successor[member] = live.content(record)
                if family == "syncthing":
                    filename = filename.replace("-1.0-1-", "-2.0-1-")
                    new[name] = {**predecessor, "version": "2.0-1", "filename": filename}
                    for member in (filename, filename + ".sig"):
                        self.successor[member] = live.content(asset(member.encode(), 1))
                    transport.append({"filename": filename, **self.successor[filename]})
        auth = authorization_evidence({**self.state["authorization"], "package": "syncthing",
                                       "retention": dict.fromkeys(new, 2), "files": transport}, "2.0-1")
        self.state.update(authorization=auth, live=old, candidates=new)
        self.state["displacement"] = live.displacement_authority(
            self.state, live.family_members("syncthing", old),
        )
        self.original_rolling = copy.deepcopy(self.api.releases[live.TAG])

    def replace_record(self, name, payload):
        self.assets[name] = remote_asset(payload, self.assets[name][0]["id"])

    def record(self, suffix):
        name, = [name for name in self.assets if name.endswith(suffix)]
        return name, base64.b64decode(self.assets[name][1])

    def test_empty_inventory_is_idle_and_missing_or_unavailable_is_not(self):
        self.assertEqual(self.store.require_idle()["assets"], {})
        for defect in ("error", "invalid"):
            with self.subTest(defect=defect):
                self.config.update(inventory_tag=RECOVERY_TAG, inventory_defect=defect)
                with self.assertRaises((OSError, ValueError)):
                    self.store.require_idle()
        del self.config["release"][RECOVERY_TAG]
        with self.assertRaises(OSError):
            self.store.require_idle()
        self.assertEqual(self.api.operations, [])

    def test_unprovisioned_or_mismatched_destination_refuses(self):
        for repository_id, release_id in ((REPOSITORY_ID, None), (999, RECOVERY_ID),
                                           (REPOSITORY_ID, 40)):
            with self.subTest(repository_id=repository_id, release_id=release_id):
                store = RecoveryStore(live.REPOSITORY, repository_id, release_id,
                                      run=lambda *args: self.api.get(args))
                with self.assertRaises(ValueError):
                    store.require_idle()
        self.config["repository"] = {"id": REPOSITORY_ID, "full_name": "other/packages"}
        with self.assertRaises(ValueError):
            self.store.require_idle()
        self.assertEqual(self.api.operations, [])

    def test_changed_inventory_during_discovery_cannot_admit_new_preparation(self):
        self.config[f"snapshot:{RECOVERY_TAG}:0:2"] = [["insert", RECOVERY_TAG, "unexpected.json"]]
        with self.assertRaisesRegex(ValueError, "Recovery inventory changed"):
            self.prepare()
        self.assertEqual(self.api.operations, [])
        self.assertEqual(set(self.assets), {"unexpected.json"})

    def test_preparation_writes_only_exact_predecessor_metadata_and_canonical_records(self):
        prepared = self.prepare()
        self.assertEqual(prepared["state"], "pending")
        self.assertEqual(len(self.api.operations), 7)
        self.assertEqual(len(self.assets), 7)
        prefix = "w03-" + prepared["transaction"] + "-"
        for name in live.METADATA - {live.KEY}:
            self.assertEqual(base64.b64decode(self.assets[prefix + name][1]),
                             (self.root / name).read_bytes())
        for suffix in ("-preparing.json", "-prepared.json"):
            name, data = self.record(suffix)
            self.assertTrue(name.startswith(prefix))
            self.assertEqual(data, live.canonical_json(json.loads(data)))
        self.assertEqual(self.store.inspect()[1], prepared)
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(len(self.api.operations), 7)

    def test_malformed_duplicate_noncanonical_unsupported_and_corrupt_intent(self):
        self.prepare()
        name, data = self.record("-preparing.json")
        intent = json.loads(data)
        intent["intent"]["predecessor"]["release_id"] += 1
        unsupported = {**json.loads(data), "schema": 2}
        unknown = {**json.loads(data), "unexpected": True}
        for invalid in (b'{"truncated":', data + b'\n', b'{"schema":1,' + data[1:],
                        *(live.canonical_json(item) for item in (intent, unsupported, unknown))):
            with self.subTest(invalid=invalid[:45]):
                self.replace_record(name, invalid)
                with self.assertRaises(ValueError):
                    self.store.require_idle()
        self.assertEqual(len(self.api.operations), 7)

    def test_competing_or_orphaned_transaction_is_unresolved(self):
        self.prepare()
        name, data = self.record("-preparing.json")
        competitor = json.loads(data)
        competitor["intent"]["authorization"]["job_id"] += 1
        state = {**self.state, "authorization": competitor["intent"]["authorization"]}
        state["displacement"] = live.displacement_authority(state, {})
        competitor["intent"]["transition"] = live.transition_intent(state, self.successor)
        competitor["transaction"] = transaction_id(competitor["intent"])
        self.assets[name_for(competitor["transaction"], "preparing.json")] = remote_asset(
            live.canonical_json(competitor), 999)
        with self.assertRaisesRegex(ValueError, "Conflicting recovery transactions"):
            self.store.require_idle()
        del self.assets[name]
        with self.assertRaises(ValueError):
            self.store.require_idle()
        self.assertEqual(len(self.api.operations), 7)

    def test_prepared_record_must_bind_exact_preparation_and_payload_identities(self):
        self.prepare()
        name, data = self.record("-prepared.json")
        for defect in ("preparing", "transaction", "payloads"):
            with self.subTest(defect=defect):
                value = json.loads(data)
                if defect == "preparing":
                    value[defect]["id"] += 100
                elif defect == "transaction":
                    value[defect] = "0" * 64
                else:
                    value[defect]["SHA256SUMS"]["id"] += 100
                self.replace_record(name, live.canonical_json(value))
                with self.assertRaises(ValueError):
                    self.store.inspect()
        self.assertEqual(len(self.api.operations), 7)

    def assert_history_protected(self):
        history = runpy.run_path(str(PIPELINE / "publish-history.py"))
        prune = history["prune_verified_history"]
        load = Mock()
        with patch.dict(prune.__globals__, {"require_recovery_idle": self.store.require_idle,
                                           "load_pruning_journal": load}):
            with self.assertRaisesRegex(ValueError, "Unresolved rolling publication recovery"):
                prune("broot", "A" * 40, "broot-1.0-1-x86_64.pkg.tar.zst", before_mutation=lambda: None)
        load.assert_not_called()
        self.assertEqual(len(self.api.operations), 7)

    def test_unresolved_state_blocks_new_pruning_before_journal_persistence(self):
        self.prepare()
        self.assert_history_protected()

    def test_terminal_discovery_requires_exact_links_and_content(self):
        prepared = self.prepare()
        transaction = prepared["transaction"]
        name = name_for(transaction, "terminal.json")
        record = {"schema": 1, "transaction": transaction, "prepared": prepared["prepared_asset"],
                  "outcome": "restored", "snapshot": self.predecessor}
        damaged = copy.deepcopy(record)
        damaged["snapshot"]["assets"]["SHA256SUMS"]["sha256"] = "0" * 64
        self.assets[name] = remote_asset(live.canonical_json(damaged), 950)
        with self.assertRaises(ValueError):
            self.store.require_idle()
        published = {**record, "outcome": "published", "snapshot": {**self.predecessor, "assets": {
            name: self.predecessor["assets"][name] if name == live.KEY else
            {**asset(b"placeholder", 1100 + i), **identity}
            for i, (name, identity) in enumerate(self.successor.items())
        }}}
        auth = self.state["authorization"]
        self.state["authorization"] = authorization_evidence({**auth, "run": auth["run"] + 1}, auth["version"])
        self.state["displacement"] = live.displacement_authority(self.state, {})
        for terminal in (record, published):
            with self.subTest(outcome=terminal["outcome"]):
                self.assets[name] = remote_asset(live.canonical_json(terminal), 950)
                self.assertEqual(self.store.inspect()[1]["state"], "pending")
                self.assertEqual(self.store.inspect()[1]["unverified_terminal"], terminal)
                before = copy.deepcopy(self.api.releases)
                with self.assertRaisesRegex(ValueError, "Unresolved rolling publication recovery"):
                    self.prepare()
                self.assert_history_protected()
                self.assertEqual(self.api.releases, before)
        published["snapshot"]["assets"]["SHA256SUMS"]["id"] = (
            self.predecessor["assets"]["SHA256SUMS"]["id"]
        )
        self.assets[name] = remote_asset(live.canonical_json(published), 950)
        with self.assertRaises(ValueError):
            self.store.require_idle()
        self.assertEqual(len(self.api.operations), 7)

    def test_missing_corrupt_substituted_or_inaccessible_required_payload_blocks(self):
        self.prepare()
        name, = [name for name in self.assets if name.endswith("-SHA256SUMS")]
        original = copy.deepcopy(self.assets[name])
        for defect in ("missing", "corrupt", "substituted", "inaccessible"):
            with self.subTest(defect=defect):
                self.assets[name] = copy.deepcopy(original)
                self.config.pop("inaccessible", None)
                if defect == "missing":
                    del self.assets[name]
                elif defect == "corrupt":
                    self.assets[name][1] = base64.b64encode(b"changed").decode()
                elif defect == "substituted":
                    self.assets[name][0]["id"] += 1000
                else:
                    self.config["inaccessible"] = [name]
                with self.assertRaises((OSError, ValueError)):
                    self.store.inspect(verify_payloads=True)
                with self.assertRaises((OSError, ValueError)):
                    self.store.require_idle()
        self.assertEqual(len(self.api.operations), 7)

    def test_lost_record_and_payload_responses_leave_discoverable_state(self):
        for operation in (1, 2, 7):
            with self.subTest(operation=operation):
                self.assets.clear()
                self.api.operations.clear()
                self.api.requests = 0
                self.config["ambiguous"] = operation
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertEqual(len(self.api.operations), operation)
                self.assertEqual(len(self.assets), operation)
                self.assertEqual(self.store.inspect()[1]["state"],
                                 "pending" if operation == 7 else "preparing")
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertEqual(len(self.api.operations), operation)

    def test_exact_recovery_asset_headroom_for_maximum_replacement(self):
        self.full_family_replacement()
        self.assertEqual(len(self.state["candidates"]), 6)
        # Seven preparation assets, 17 forward and 17 restoration upload
        # identities, one ambiguity asset and one terminal receipt.
        with patch("publication_recovery.MAX_ASSETS", 42):
            with self.assertRaisesRegex(ValueError, "Insufficient publication recovery capacity"):
                self.prepare()
        self.assertEqual(self.api.operations, [])
        with patch("publication_recovery.MAX_ASSETS", 43):
            self.assertEqual(self.prepare()["state"], "pending")
        self.assertEqual(len(self.api.operations), 7)

    def test_exact_rolling_asset_headroom_during_overlap(self):
        self.full_family_replacement(carry_all=True)
        maximum = len(self.predecessor["assets"]) + 12
        self.assertGreater(maximum, 43)
        with patch("publication_recovery.MAX_ASSETS", maximum - 1):
            with self.assertRaisesRegex(ValueError, "Insufficient publication recovery capacity"):
                self.prepare()
        self.assertEqual(self.api.operations, [])
        with patch("publication_recovery.MAX_ASSETS", maximum):
            self.assertEqual(self.prepare()["state"], "pending")
        self.assertEqual(len(self.api.operations), 7)

    def test_paginated_inventory_enforces_service_asset_ceiling(self):
        self.assets.update({f"fixture-{i}": remote_asset(b"fixture", 2000 + i) for i in range(1000)})
        self.assertEqual(len(self.store.read()["assets"]), 1000)
        self.assets["extra"] = remote_asset(b"fixture", 4000)
        with self.assertRaisesRegex(ValueError, "Release inventory exceeds asset limit"):
            self.prepare()
        self.assertEqual(self.api.operations, [])
        self.assertEqual(len(self.assets), 1001)

    def test_exact_aggregate_byte_headroom_for_maximum_replacement(self):
        self.full_family_replacement()
        transition = live.transition_intent(self.state, self.successor)
        intent = {"repository_id": REPOSITORY_ID, "recovery": {
            "repository": live.REPOSITORY, "release": RECOVERY_TAG, "release_id": RECOVERY_ID,
        }, "authorization": self.state["authorization"], "predecessor": self.predecessor,
            "packages": self.state["live"], "candidates": self.state["candidates"], "transition": transition}
        size = len(live.canonical_json({"schema": 1, "transaction": transaction_id(intent), "intent": intent}))
        required = size + sum(self.predecessor["assets"][name]["size"] for name in live.METADATA_ORDER)
        required += 37 * live.MAX_RECEIPT  # 34 identities, one ambiguity, one terminal, one prepared.
        with patch("publication_recovery.MAX_STORAGE_BYTES", required - 1):
            with self.assertRaisesRegex(ValueError, "Insufficient publication recovery capacity"):
                self.prepare()
        self.assertEqual(self.api.operations, [])
        with patch("publication_recovery.MAX_STORAGE_BYTES", required):
            self.assertEqual(self.prepare()["state"], "pending")
        self.assertEqual(len(self.api.operations), 7)

    def test_successor_file_limit_at_boundary(self):
        record = self.successor["t4t3z0r.db"]
        record["size"] = MAX_COMPRESSED_BYTES + 1
        with self.assertRaisesRegex(ValueError, "Invalid recovery content identity"):
            self.prepare()
        self.assertEqual(self.api.operations, [])
        record["size"] = MAX_COMPRESSED_BYTES
        self.assertEqual(self.prepare()["state"], "pending")
        self.assertEqual(len(self.api.operations), 7)

    def test_receipt_bound_refuses_one_byte_over_before_download(self):
        self.prepare()
        name, data = self.record("-preparing.json")
        record = self.assets[name][0]
        observed = len(self.api.downloads)
        with patch("publication_recovery.MAX_RECEIPT", len(data) - 1):
            with self.assertRaisesRegex(ValueError, "Invalid recovery content identity"):
                self.store.read_record(name, record)
        self.assertEqual(len(self.api.downloads), observed)
        with patch("publication_recovery.MAX_RECEIPT", len(data)):
            self.assertEqual(self.store.read_record(name, record), json.loads(data))
        self.assertEqual(len(self.api.downloads), observed + 1)
        self.assertEqual(len(self.api.operations), 7)

    def test_changed_authority_at_preparation_boundaries_never_advances(self):
        def revoked():
            if len(self.api.operations) >= stop:
                raise ValueError("fixture authority revoked")

        for stop in (0, 1, 6, 7):
            with self.subTest(stop=stop):
                self.api.operations.clear()
                self.assets.clear()
                with self.assertRaisesRegex(ValueError, "fixture authority revoked"):
                    self.prepare(revoked)
                self.assertEqual(len(self.api.operations), stop)

    def test_missing_or_changed_predecessor_metadata_refuses_before_any_upload(self):
        path = self.root / "SHA256SUMS"
        path.unlink()
        with self.assertRaises((OSError, ValueError)):
            self.prepare()
        path.write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.api.operations, [])
