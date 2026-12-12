"""Use the shared public-key shell entry point against isolated release APIs."""

import base64
import copy
import hashlib
import json
import os
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from publication_fixture import (
    CONFIG, PIPELINE, RECOVERY_ID, RECOVERY_TAG, REPOSITORY_ID, RESULTS, asset,
    authorization_evidence, remote_asset, setup_api,
)

import live_publication as live
from exact_release_assets import ReleaseAssets
from publication_recovery import name_for, transaction_id

PUBLISHER = PIPELINE / "publish-verified-repository.sh"


def package(name, version):
    return {"name": name, "version": version, "architecture": "x86_64",
            "filename": f"{name}-{version}-x86_64.pkg.tar.zst"}


def checksum(files):
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                   for name, data in sorted(files.items())).encode()


class PublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.keys = Path(temp.name)
        cls.env = {key: value for key, value in os.environ.items() if key not in (
            "ARCH_REPO_SIGNING_KEY", "ARCH_REPO_SIGNING_PASSPHRASE", "GPG_AGENT_INFO",
            "ADDITIONAL_PACKAGE_FILES",
        )}
        cls.gpg_env = {**cls.env, "GNUPGHOME": str(cls.keys)}
        cls.addClassCleanup(subprocess.run, ["gpgconf", "--homedir", str(cls.keys), "--kill", "all"],
                            capture_output=True, check=True)
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                        "--quick-generate-key", "Fixture publisher", "ed25519", "sign", "0"],
                       env=cls.gpg_env, capture_output=True, check=True)
        keys = subprocess.check_output(["gpg", "--batch", "--with-colons", "--list-secret-keys"],
                                       env=cls.gpg_env, text=True)
        cls.signer = next(line.split(":")[9] for line in keys.splitlines() if line.startswith("fpr:"))
        cls.key = subprocess.check_output(["gpg", "--batch", "--armor", "--export", cls.signer],
                                          env=cls.gpg_env)

    def setUp(self):
        self.configure()

    def sign(self, payload):
        return subprocess.check_output(["gpg", "--batch", "--pinentry-mode", "loopback",
                                        "--local-user", self.signer, "--detach-sign"],
                                       input=payload, env=self.gpg_env)

    def configure(self, *, family="broot", old_names=None, new_names=None, retain=2):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {**type(self).env, "SIGNING_SUBKEY": self.signer,
                    "PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"]}
        old_names = (family,) if old_names is None else old_names
        new_names = (family,) if new_names is None else new_names
        old = live.package_index([package(name, "1.0-1") for name in (*old_names, "yazi")])
        new = live.package_index([package(name, "2.0-1") for name in new_names])
        self.old = {name: old[name]["filename"] for name in old_names}
        self.new = {name: new[name]["filename"] for name in new_names}

        def signed(files, name, data):
            files[name] = data
            files[name + ".sig"] = self.sign(data)

        original = {live.KEY: self.key}
        for suffix in ("db", "files"):
            signed(original, f"t4t3z0r.{suffix}", f"original {suffix}".encode())
        for item in old.values():
            signed(original, item["filename"], item["filename"].encode())
        original["SHA256SUMS"] = checksum(original)
        self.original = original
        self.snapshot = {"repository": live.REPOSITORY, "release": live.TAG, "release_id": 40,
                         "assets": {name: asset(data, i)
                                    for i, (name, data) in enumerate(original.items(), 1)}}
        signed_candidates = {}
        for name in self.new.values():
            signed(signed_candidates, name, name.encode())
        auth = {"operation": "ordinary", "repository": live.REPOSITORY, "package": family,
                "run": 30, "execution_attempt": 1, "acceptance": {"mode": "explicit"},
                "manifest_sha256": "a" * 64, "retention": dict.fromkeys(new_names, retain),
                "signing_subkey": self.signer,
                "files": [{"filename": name, **{k: v for k, v in asset(
                    signed_candidates[name], 1).items() if k in ("size", "sha256")}}
                          for name in self.new.values()]}
        auth = self.auth = authorization_evidence(auth, "2.0-1")

        def collect(_root, stage, **_kwargs):
            assets = stage / "assets"
            assets.mkdir()
            for name, data in original.items():
                (assets / name).write_bytes(data)
            return self.snapshot, old

        live.prepare(self.root, auth, lambda: auth, read=lambda: self.snapshot,
                     collect_live=collect,
                     inspect=lambda *_: new, compare=lambda *_: int(bool(old_names)))
        self.state = live.prepared(self.root)
        key = self.root / "arch/keys" / live.KEY
        key.parent.mkdir(parents=True)
        key.write_bytes(self.key)
        self.output = self.root / "repo-output"
        self.output.mkdir(mode=0o700)
        self.staging = self.root / "archive-output"
        successor = {name: data for name, data in original.items()
                     if name not in {asset_name for old_file in self.old.values()
                                     for asset_name in (old_file, old_file + ".sig")}}
        successor.update(signed_candidates)
        for suffix in ("db", "files"):
            signed(successor, f"t4t3z0r.{suffix}", f"successor {suffix}".encode())
        successor.pop("SHA256SUMS")
        successor["SHA256SUMS"] = checksum(successor)
        for name, data in successor.items():
            (self.output / name).write_bytes(data)
        if self.old:
            self.staging.mkdir()
        self.assembly = self.root / "archive-state.txt"
        lines = ["batch-v2"] if len(self.new) > 1 else []
        for name, filename in self.new.items():
            old_file = self.old.get(name, "")
            lines.extend((name, filename, old_file))
            if old_file:
                for filename in (old_file, old_file + ".sig"):
                    (self.staging / filename).write_bytes(original[filename])
        self.assembly.write_text("\n".join(lines) + "\n")
        self.config = setup_api(self.root, self.env, self.snapshot, original, {**old, **new},
                                history=self.old)
        self.config["retention"] = auth["retention"]

    def execute(self):
        (self.root / CONFIG).write_text(json.dumps(self.config))
        return subprocess.run(["bash", str(PUBLISHER)], cwd=self.root, env=self.env,
                              capture_output=True, text=True, timeout=25)

    def results(self):
        return json.loads((self.root / RESULTS).read_text())

    def operations(self):
        return self.results()["operations"]

    def assert_stopped(self, error=None, operations=()):
        result = self.execute()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        if error is not None:
            self.assertIn(error, result.stderr)
        self.assertEqual(self.operations(), list(operations))
        self.assertEqual(self.results()["prunes"], [])

    def exact_operations(self):
        old, new = self.old, self.new
        expected = []
        for i, (family, name) in enumerate(old.items(), 200):
            expected.extend([["POST", f"arch-history-{family}", n, i] for n in (name, name + ".sig")])
        for name in new.values():
            expected.extend([["POST", live.TAG, n, 40] for n in (name, name + ".sig")])
        for suffix in ("SHA256SUMS", "t4t3z0r.files.sig", "t4t3z0r.files", "t4t3z0r.db.sig", "t4t3z0r.db"):
            expected.extend([["DELETE", live.TAG, suffix, self.snapshot["assets"][suffix]["id"]],
                             ["POST", live.TAG, suffix, 40]])
        expected.extend(["DELETE", live.TAG, n, self.snapshot["assets"][n]["id"]]
                        for name in old.values() for n in (name, name + ".sig"))
        return expected

    def pending_pruning(self, *, conflicting=False, completed=0, archived=False):
        """Build a canonical journal using the real retention planner."""
        history = runpy.run_path(str(PIPELINE / "publish-history.py"))
        planner = runpy.run_path(str(PIPELINE / "plan-history-pruning.py"))
        tag = "arch-history-broot"
        release = self.config["release"][tag]
        remote = release["assets"]
        versions = {package("broot", version)["filename"]: version
                    for version in ("2.1-1", "2.2-1", "2.3-1")}
        old = self.old["broot"]
        if conflicting or archived:
            versions[old] = "1.0-1"
        for i, filename in enumerate(versions, 1):
            for offset, name in enumerate((filename, filename + ".sig")):
                data = self.original.get(name)
                if data is None:
                    data = self.sign(filename.encode()) if offset else filename.encode()
                remote[name] = remote_asset(data, 300 + i * 2 + offset)
        snapshot = {"repository": live.REPOSITORY, "release": tag, "release_id": release["id"],
                    "assets": {name: record for name, (record, _) in remote.items()}}
        protected = old if archived else package("broot", "2.3-1")["filename"]
        plan = planner["plan_pruning"](
            "broot", list(remote), versions, protected, 2,
            compare=lambda left, right: (left > right) - (left < right),
        )
        plan["verified_metadata"] = {
            "package": "broot", "release": tag, "snapshot": snapshot, "names": list(remote),
            "sha256": {name: record["sha256"] for name, record in snapshot["assets"].items()},
            "versions": versions,
        }
        journal = history["prepare_pruning_transaction"](plan)
        payload = history["encode_pruning_journal"](journal)
        journal_name = history["JOURNAL_NAME"]
        remote[journal_name] = remote_asset(payload, 350)
        for target in journal["delete"][:completed]:
            del remote[target["name"]]
        deletes = [["DELETE", tag, target["name"], target["id"]]
                   for target in journal["delete"][completed:]]
        return journal, [*deletes, ["DELETE", tag, journal_name, 350]]

    def preparation_operations(self):
        publisher = runpy.run_path(str(PIPELINE / "publish-repository.py"))
        transition, _ = publisher["assemble_intent"](self.root, self.state, lambda _: self.config["packages"])
        transaction = transaction_id({
            "repository_id": REPOSITORY_ID,
            "recovery": {"repository": live.REPOSITORY, "release": RECOVERY_TAG, "release_id": RECOVERY_ID},
            "authorization": self.state["authorization"], "predecessor": self.state["snapshot"],
            "packages": self.state["live"], "candidates": self.state["candidates"], "transition": transition,
        })
        names = ("preparing.json", *live.METADATA_ORDER, "prepared.json")
        return [["POST", RECOVERY_TAG, name_for(transaction, name), RECOVERY_ID] for name in names]

    def assert_prepared(self, *, archival=None):
        preparation = self.preparation_operations()
        archival = self.exact_operations()[:2 * len(self.old)] if archival is None else archival
        rolling = copy.deepcopy(self.config["release"][live.TAG])
        self.assert_stopped("rolling publication held for W03-C/D", [*archival, *preparation])
        result = self.results()
        self.assertEqual(result["release"][live.TAG], rolling)
        recovery = result["release"][RECOVERY_TAG]["assets"]
        for _, tag, name, _ in preparation:
            record, data = recovery[name]
            self.assertIn([tag, name, record["id"]], result["download_ids"])
            if not name.endswith(".json"):
                original = name.split("-", 2)[2]
                self.assertEqual(base64.b64decode(data), self.original[original])
        self.assertEqual(result["refreshes"].count("mutation"), 2)
        preparing, prepared = (json.loads(base64.b64decode(recovery[preparation[i][2]][1])) for i in (0, -1))
        intent = preparing["intent"]["transition"]
        self.assertEqual(preparing["intent"]["predecessor"], self.snapshot)
        expected = self.exact_operations()[2 * len(self.old):]
        self.assertEqual([
            ["DELETE", live.TAG, op["name"], op["original"]["id"]] if "original" in op
            else ["POST", live.TAG, op["name"], self.snapshot["release_id"]]
            for op in intent["operations"]
        ], expected)
        return prepared["archives"]

    def test_exact_single_replacement_and_metadata_order(self):
        result = self.assert_prepared()
        pair = self.state["displacement"]["outputs"][0]["original"]
        receipt = result["broot"]
        self.assertEqual(receipt["original_sha256"], live.digest_json(pair))
        self.assertEqual(receipt["historical"]["release_id"], 200)
        self.assertEqual(set(receipt["historical"]["assets"]), set(pair["assets"]))
        downloads = [name for tag, name, _ in self.results()["download_ids"]
                     if tag == "arch-history-broot"]
        filename = pair["package"]["filename"]
        # Individual upload confirmation, archival verification, final durable verification.
        self.assertEqual(downloads, [filename, filename + ".sig"] * 3)

    def test_archive_id_change_after_archival_blocks_first_recovery_upload(self):
        self.config["refresh-4"] = [["replace", "arch-history-broot", self.old["broot"]]]
        self.assert_stopped("Archived pair evidence does not match", self.exact_operations()[:2])
        self.assertEqual(self.results()["release"][RECOVERY_TAG]["assets"], {})

    def test_newer_publication_blocks_an_older_approved_candidate_before_signing(self):
        older = package("broot", "1.5-1")
        candidate = {older["name"]: older}
        authority = {**self.auth, "run": self.auth["run"] - 1,
                     "files": [{"filename": older["filename"]}]}
        self.assertEqual(live.eligible("broot", self.state["live"], candidate, explicit=True),
                         {"broot": self.state["live"]["broot"]})
        self.assert_prepared()
        completed = self.results()
        # Exercise the W02 signing guard against a fixture representing a
        # newer installed generation. W03-B only executes preparation above.
        snapshot = {**self.snapshot, "assets": {
            path.name: asset(path.read_bytes(), 1000 + slot)
            for slot, path in enumerate(self.output.iterdir())
        }}
        successor = live.package_index([
            *self.state["candidates"].values(), self.state["live"]["yazi"],
        ])

        def download(name, record, destination):
            self.assertEqual(record, snapshot["assets"][name])
            (destination / name).write_bytes((self.output / name).read_bytes())

        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            key = checkout / "arch/keys" / live.KEY
            key.parent.mkdir(parents=True)
            key.write_bytes(self.key)

            def collect(root, stage, *, read):
                return live.collect(root, stage, read=read, download=download,
                                    verify=lambda _: list(successor.values()))

            with self.assertRaisesRegex(ValueError, "requires advancement: broot 1.5-1 <= 2.0-1"):
                live.prepare(checkout, authority, lambda: authority, read=lambda: snapshot,
                             collect_live=collect, inspect=lambda *_: candidate)
            self.assertFalse((checkout / live.STAGING / "state.json").exists())
        self.assertEqual(self.operations(), completed["operations"])

    def test_batch_upload_order(self):
        self.configure(family="wezterm", old_names=("wezterm", "wezterm-debug"),
                       new_names=("wezterm", "wezterm-debug"))
        self.assert_prepared()

    def test_optional_companion_replaced_and_new_optional_is_distinct(self):
        for old_names in (("broot", "broot-debug"), ("broot",)):
            with self.subTest(old=old_names):
                self.configure(old_names=old_names, new_names=("broot", "broot-debug"))
                self.assertEqual(self.state["displacement"]["outputs"][1]["kind"],
                                 "replacement" if len(old_names) == 2 else "new")
                self.assert_prepared()

    def test_first_publication_does_not_need_durable_archive(self):
        self.configure(old_names=(), retain=0)
        self.assertEqual(self.state["displacement"]["publication"], "first")
        self.assertEqual(self.assert_prepared(), {})

    def test_zero_retention_refuses_displacement(self):
        self.configure(retain=0)
        self.assert_stopped("Durable preservation unavailable at zero retention")

    def test_all_pairs_archived_before_first_live_write(self):
        self.configure(old_names=("broot", "broot-debug"), new_names=("broot", "broot-debug"))
        self.config["deny"] = 3
        self.assert_stopped("HTTP 422", self.exact_operations()[:3])

    def test_partial_history_resume_preserves_existing_identity(self):
        old = self.old["broot"]
        self.config["release"]["arch-history-broot"]["assets"][old] = remote_asset(self.original[old], 802)
        receipt = self.assert_prepared(archival=self.exact_operations()[1:2])
        self.assertEqual(receipt["broot"]["historical"]["assets"][old]["id"], 802)

    def test_unavailable_history_blocks_live(self):
        self.config["release"].pop("arch-history-broot")
        self.assert_stopped("Missing fixture release arch-history-broot")

    def test_recovery_destination_failure_cannot_mutate_rolling_or_history(self):
        before = copy.deepcopy(self.config["release"][live.TAG])
        del self.config["release"][RECOVERY_TAG]
        self.assert_stopped()
        self.assertEqual(self.results()["release"][live.TAG], before)

    def test_incomplete_recovery_blocks_archive_and_previously_journaled_deletions(self):
        self.config["ambiguous"] = 3
        self.assert_stopped("Unconfirmed release mutation",
                            [*self.exact_operations()[:2], self.preparation_operations()[0]])
        self.config["release"] = self.results()["release"]
        del self.config["ambiguous"]
        self.pending_pruning(conflicting=True, completed=2)
        before = copy.deepcopy(self.config["release"])
        self.assert_stopped("Unresolved rolling publication recovery")
        self.assertEqual(self.results()["release"], before)

    def test_archive_staging_substitution_with_valid_signed_pair(self):
        old = self.old["broot"]
        data = b"validly signed different payload"
        (self.staging / old).write_bytes(data)
        (self.staging / (old + ".sig")).write_bytes(self.sign(data))
        self.assert_stopped()

    def test_stage_missing_extra_changed_or_unsafe(self):
        for defect in ("missing", "extra", "changed", "symlink", "fifo", "hardlink", "assembly",
                       "missing-assembly", "directory-symlink", "changed-signature"):
            with self.subTest(defect=defect):
                self.configure()
                old = self.staging / self.old["broot"]
                if defect == "missing":
                    old.unlink()
                elif defect == "extra":
                    (self.staging / ".unexpected").write_bytes(b"x")
                elif defect == "changed":
                    old.write_bytes(b"x" * old.stat().st_size)
                elif defect == "changed-signature":
                    signature = Path(str(old) + ".sig")
                    signature.write_bytes(b"x" * signature.stat().st_size)
                elif defect == "assembly":
                    self.assembly.write_text(self.assembly.read_text().replace("1.0-1", "0.5-1"))
                elif defect == "missing-assembly":
                    self.assembly.unlink()
                elif defect == "directory-symlink":
                    moved = self.staging.with_name("moved")
                    self.staging.rename(moved)
                    self.staging.symlink_to(moved)
                else:
                    original = old.rename(self.root / "original")
                    if defect == "symlink":
                        old.symlink_to(original)
                    elif defect == "hardlink":
                        old.hardlink_to(original)
                    else:
                        os.mkfifo(old)
                self.assert_stopped()

    def test_staging_without_displacement_is_rejected(self):
        self.configure(old_names=())
        self.staging.mkdir()
        (self.staging / "extra").touch()
        self.assert_stopped("Unexpected or missing archive staging files")

    def test_invalid_successor_before_any_mutation(self):
        for defect in ("candidate", "extra", "missing-signature", "checksum", "pinned-key",
                       "unrelated-signature", "database", "database-signature"):
            with self.subTest(defect=defect):
                self.configure()
                if defect == "candidate":
                    (self.output / self.new["broot"]).write_bytes(b"x")
                elif defect == "extra":
                    (self.output / "rogue.pkg.tar.zst").touch()
                elif defect == "missing-signature":
                    (self.output / (self.new["broot"] + ".sig")).unlink()
                elif defect == "checksum":
                    (self.output / "SHA256SUMS").write_bytes(b"x")
                elif defect in ("pinned-key", "unrelated-signature"):
                    name = live.KEY if defect == "pinned-key" else package("yazi", "1.0-1")["filename"] + ".sig"
                    (self.output / name).write_bytes(b"x")
                elif defect == "database":
                    self.config["invalid_database"] = True
                else:
                    (self.output / "t4t3z0r.db.sig").write_bytes(self.sign(b"different database"))
                    self.config["verify_signatures"] = True
                    (self.output / "SHA256SUMS").write_bytes(checksum({
                        p.name: p.read_bytes() for p in self.output.iterdir() if p.name != "SHA256SUMS"}))
                self.assert_stopped()

    def test_changed_successor_bytes_at_mutation_boundary(self):
        self.config["after-2"] = [["local", "repo-output/t4t3z0r.db"]]
        self.assert_stopped("staging file identity changed", self.exact_operations()[:2])

    def test_false_incomplete_or_mismatched_archive_receipt(self):
        for field in ("release_id", "signature", "digest", "repository"):
            with self.subTest(field=field):
                self.config["false_receipt"] = field
                self.assert_stopped("Archived pair evidence does not match", self.exact_operations()[:2])

    def test_historical_conflict_and_preexisting_download_mismatch(self):
        for stale_digest in (False, True):
            self.configure()
            name = self.old["broot"]
            existing = remote_asset(b"conflicting history", 430)
            if stale_digest:
                existing[0] = asset(self.original[name], 430)
            self.config["release"]["arch-history-broot"]["assets"][name] = existing
            self.assert_stopped("size mismatch" if stale_digest else "conflicting archived asset")

    def test_same_name_archive_replacement_or_disappearance_prevents_live_deletion(self):
        for mutation in ("replace", "drop", "digest", "corrupt", "replace-release"):
            with self.subTest(mutation=mutation):
                self.configure()
                offset = 9
                spec = [mutation, "arch-history-broot"]
                old = self.old["broot"]
                if mutation != "replace-release":
                    spec.append(old + ".sig" if mutation == "drop" else old)
                self.config[f"after-{offset}"] = [spec]
                self.assert_stopped(operations=[*self.exact_operations()[:2], *self.preparation_operations()])
                rolling = self.results()["release"][live.TAG]["assets"]
                for name in (old, old + ".sig"):
                    self.assertEqual(rolling[name][0], self.snapshot["assets"][name])

    def test_predecessor_release_id_and_unexpected_live_assets(self):
        for change in (["replace-release", live.TAG],
                       ["insert", live.TAG, "unexpected-1-1-any.pkg.tar.zst"],
                       ["insert", live.TAG, "orphan-1-1-any.pkg.tar.zst.sig"],
                       ["insert", live.TAG, "unexpected.txt"]):
            with self.subTest(change=change):
                self.config["refresh-1"] = [change]
                self.assert_stopped("Live predecessor release or asset identity changed")

    def test_duplicate_remote_names_ids_or_incomplete_inventory(self):
        for defect in ("duplicate-id", "duplicate-name", "incomplete", "error"):
            with self.subTest(defect=defect):
                self.config.update(inventory_tag=live.TAG, inventory_defect=defect, at=3)
                self.assert_stopped(operations=[*self.exact_operations()[:2], self.preparation_operations()[0]])

    def test_collision_between_observation_and_upload_is_not_adopted(self):
        preparing = self.preparation_operations()[0]
        self.config["before-3"] = [["insert", RECOVERY_TAG, preparing[2]]]
        self.assert_stopped("HTTP 422", [*self.exact_operations()[:2], preparing])
        observed = self.results()["release"][RECOVERY_TAG]["assets"][preparing[2]]
        self.assertEqual(observed[0]["id"], 801)

    @unittest.skip("Requires W03-C/D rolling execution and verified completion")
    def test_replaced_metadata_at_delete_boundary_cannot_be_deleted_by_name(self):
        name = "SHA256SUMS"
        original_id = self.snapshot["assets"][name]["id"]
        self.config["before-5"] = [["replace", live.TAG, name]]
        self.assert_stopped("HTTP 404", [*self.exact_operations()[:4],
                                        ["DELETE", None, None, original_id]])
        observed = self.results()["release"][live.TAG]["assets"][name][0]["id"]
        self.assertEqual(observed, original_id + 10000)

    def test_changes_after_prior_confirmation_are_checked_at_next_boundary(self):
        operations = [*self.exact_operations()[:2], *self.preparation_operations()]
        cases = (
            (6, ["insert", live.TAG, "unexpected-1-1-any.pkg.tar.zst"], 3),
            (7, ["replace", live.TAG, "SHA256SUMS"], 4),
        )
        for refresh, change, completed in cases:
            with self.subTest(change=change):
                field = f"refresh-{refresh}"
                self.config[field] = [change]
                self.assert_stopped(operations=operations[:completed])
                del self.config[field]

    def test_original_asset_id_cannot_be_reused_as_historical_evidence(self):
        name = self.old["broot"]
        historical = self.config["release"]["arch-history-broot"]["assets"]
        historical[name] = remote_asset(self.original[name], self.snapshot["assets"][name]["id"])
        self.assert_stopped("conflicting archived asset")

    def test_pending_pruning_that_targets_required_package_refuses_all_mutations(self):
        _, pending = self.pending_pruning(conflicting=True)
        self.assertEqual(pending[0][2], self.old["broot"])
        self.assert_stopped("Pending pruning journal conflicts with required archive assets")

    def test_pending_pruning_that_targets_remaining_signature_refuses_partial_pair(self):
        _, pending = self.pending_pruning(conflicting=True, completed=1)
        self.assertEqual(pending[0][2], self.old["broot"] + ".sig")
        self.assert_stopped("Pending pruning journal conflicts with required archive assets")

    def test_pending_pruning_conflict_in_completed_prefix_refuses_recovery(self):
        for completed in (2, 4):
            with self.subTest(completed=completed):
                self.configure()
                journal, pending = self.pending_pruning(conflicting=True, completed=completed)
                self.assertEqual([target["name"] for target in journal["delete"][:2]],
                                 [self.old["broot"], self.old["broot"] + ".sig"])
                self.assertNotIn(self.old["broot"], {op[2] for op in pending})
                self.assert_stopped("Pending pruning journal conflicts with required archive assets")

    def test_nonconflicting_recovery_preserves_exact_existing_pair(self):
        for completed in (0, 1):
            with self.subTest(completed=completed):
                self.configure()
                _, recovery = self.pending_pruning(archived=True, completed=completed)
                name = self.old["broot"]
                before = self.config["release"]["arch-history-broot"]["assets"][name][0]
                receipt = self.assert_prepared(archival=recovery)
                self.assertEqual(receipt["broot"]["historical"]["assets"][name], before)

    def test_recovery_then_partial_archive_can_resume_missing_signature(self):
        _, recovery = self.pending_pruning()
        archival = self.exact_operations()
        self.config["ambiguous"] = len(recovery) + 1
        self.assert_stopped("Unconfirmed release mutation", [*recovery, archival[0]])
        self.config["release"] = self.results()["release"]
        del self.config["ambiguous"]
        archive = self.config["release"]["arch-history-broot"]["assets"]
        original_record = archive[self.old["broot"]][0]
        receipt = self.assert_prepared(archival=archival[1:2])
        observed = receipt["broot"]["historical"]["assets"]
        self.assertEqual(observed[self.old["broot"]], original_record)

    def test_journal_replacement_or_progress_change_after_authorization_blocks_first_delete(self):
        tag = "arch-history-broot"
        for defect in ("journal", "progress"):
            with self.subTest(defect=defect):
                self.configure()
                _, recovery = self.pending_pruning()
                change = ["replace", tag, recovery[-1][2]] if defect == "journal" else [
                    "drop", tag, recovery[0][2]]
                # The sixth observation is the executor's initial journal load,
                # after the destination and pending journal were already bound.
                self.config[f"snapshot:{tag}:0:6"] = [change]
                self.assert_stopped("Authorized pruning journal changed")

    def test_invalid_historical_destinations_cannot_upload_or_recover(self):
        tag = "arch-history-broot"
        for change, error in (
            ({"id": 40}, "Unauthorized historical archive destination"),
            ({"id": 0}, "Invalid release identity"),
            ({"tag_name": "arch-history-yazi"}, "Invalid release identity"),
            ({"url": "https://api.github.com/repos/other/packages/releases/200"},
             "Historical destination URL"),
            ({"url": f"https://api.github.com/repos/{live.REPOSITORY}/releases/201"},
             "Historical destination URL"),
        ):
            for pending in (False, True):
                with self.subTest(change=change, pending=pending):
                    self.configure()
                    if pending:
                        self.pending_pruning()
                    self.config["release"][tag].update(change)
                    self.assert_stopped(error)

    def test_recovery_rejects_unexpected_addition_or_retained_asset_replacement(self):
        tag = "arch-history-broot"
        for operation in ("insert", "replace"):
            with self.subTest(operation=operation):
                self.configure()
                journal, recovery = self.pending_pruning()
                name = package("broot", "4.1-1")["filename"] if operation == "insert" else journal["keep"][0]
                self.config["after-1"] = [[operation, tag, name]]
                self.assert_stopped("Unexpected transaction asset change", recovery[:1])

    def test_exact_expected_post_recovery_snapshot_blocks_external_mutation(self):
        tag = "arch-history-broot"
        for change in ("insert", "replace", "drop", "digest", "replace-release"):
            with self.subTest(change=change):
                self.configure()
                journal, recovery = self.pending_pruning()
                spec = [change, tag]
                if change != "replace-release":
                    spec.append(package("broot", "4.1-1")["filename"] if change == "insert"
                                else journal["keep"][0])
                # The executor sees the exact state after removing the journal.
                # The change arrives before the caller rechecks that successor.
                self.config[f"snapshot:{tag}:{len(recovery)}:2"] = [spec]
                self.assert_stopped("Historical asset snapshot changed", recovery)

    def test_final_historical_receipt_cannot_adopt_same_byte_replacement(self):
        tag = "arch-history-broot"
        name = self.old["broot"]
        # The independent receipt read starts after both uploads were confirmed.
        self.config[f"snapshot:{tag}:2:7"] = [["replace", tag, name]]
        self.assert_stopped("Historical asset identity changed during archival",
                            self.exact_operations()[:2])

    def test_same_name_replaced_live_assets_and_unexpected_intermediate_state(self):
        for name in (self.old["broot"], self.old["broot"] + ".sig",
                     "SHA256SUMS", package("yazi", "1.0-1")["filename"]):
            with self.subTest(name=name):
                self.config["after-4"] = [["replace", live.TAG, name]]
                self.assert_stopped("Live predecessor release or asset identity changed",
                                    [*self.exact_operations()[:2], *self.preparation_operations()[:2]])

    def test_displacement_deletion_cannot_select_unrelated_or_replaced_id(self):
        name = package("yazi", "1.0-1")["filename"]
        record = self.snapshot["assets"][name]
        snapshot = copy.deepcopy(self.snapshot)
        release = ReleaseAssets(lambda: snapshot, snapshot, deletions={name: record})
        with patch("exact_release_assets.delete") as delete:
            with self.assertRaisesRegex(ValueError, "authorized deletion"):
                release.remove(name, {**record, "id": record["id"] + 1}, before_mutation=lambda: None)
            key = self.snapshot["assets"][live.KEY]
            with self.assertRaisesRegex(ValueError, "authorized deletion"):
                release.remove(live.KEY, key, before_mutation=lambda: None)
            delete.assert_not_called()

    def test_unconfirmed_mutation_response_never_retries_or_cleans_up(self):
        expected = [*self.exact_operations()[:2], *self.preparation_operations()]
        for operation in (1, 3, 5, 9):
            with self.subTest(operation=operation):
                self.config["ambiguous"] = operation
                self.assert_stopped("Unconfirmed release mutation", expected[:operation])

    def test_unrelated_response_id_does_not_authorize_upload_result(self):
        self.config["response-3"] = {"id": 700}
        self.assert_stopped("Live predecessor release or asset identity changed",
                            [*self.exact_operations()[:2], self.preparation_operations()[0]])

    def test_failure_at_each_recovery_upload_stops_next_operation(self):
        expected = [*self.exact_operations()[:2], *self.preparation_operations()]
        for operation in range(3, 10):
            with self.subTest(operation=operation):
                self.config["deny"] = operation
                self.assert_stopped("Unconfirmed release mutation", expected[:operation])

    def test_revocation_during_archival_and_later_boundaries(self):
        expected = [*self.exact_operations()[:2], *self.preparation_operations()]
        for operation in (1, 2, 3, 7, 9):
            with self.subTest(operation=operation):
                self.config = {key: value for key, value in self.config.items() if not key.startswith("after-")}
                self.config[f"after-{operation}"] = [["revoke"]]
                self.assert_stopped("Publication authority was revoked", expected[:operation])

    @unittest.skip("Requires W03-C/D rolling execution and verified completion")
    def test_final_successor_mismatch_blocks_pruning(self):
        self.config["after-16"] = [["replace", live.TAG, "t4t3z0r.db"]]
        self.assert_stopped("Live predecessor release or asset identity changed", self.exact_operations())

    @unittest.skip("Requires W03-C/D rolling execution and verified completion")
    def test_pruning_failure_reports_verified_live_successor(self):
        for failure in ("error", "bogus"):
            with self.subTest(failure=failure):
                self.config["prune"] = failure
                result = self.execute()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Live successor verified; historical pruning failed", result.stderr)
                self.assertEqual(self.operations(), self.exact_operations())

    def test_missing_credentials_or_preflight_blocks_remote_mutation(self):
        token = self.env.pop("GH_TOKEN")
        self.assert_stopped("workflow token required")
        self.env["GH_TOKEN"] = token
        self.env.pop(live.AUTHORITY_ENV)
        self.assert_stopped("Missing prepared displacement authority")

    def test_incorrectly_changed_preflight_record_cannot_be_used(self):
        path = self.root / live.STAGING / "state.json"
        original = path.read_bytes()
        state = copy.deepcopy(self.state)
        state["displacement"]["metadata_replacements"]["SHA256SUMS"]["id"] = 700
        for raw in (live.canonical_json(state), original + b" "):
            path.write_bytes(raw)
            self.assert_stopped("Prepared displacement authority changed")
        malformed = original.replace(b'"schema":1', b'"schema":1,"schema":1', 1)
        path.write_bytes(malformed)
        self.env[live.AUTHORITY_ENV] = hashlib.sha256(malformed).hexdigest()
        self.assert_stopped("Duplicate")

    def test_archive_receipt_binding_cannot_be_transplanted(self):
        publisher = runpy.run_path(str(PIPELINE / "publish-repository.py"))
        pair = self.state["displacement"]["outputs"][0]["original"]
        historical = {"repository": live.REPOSITORY, "release": "arch-history-broot",
                      "release_id": 200, "assets": {
                          name: {**record, "id": record["id"] + 1000}
                          for name, record in pair["assets"].items()}}
        intent, _ = publisher["assemble_intent"](
            self.root, self.state, lambda _: self.config["packages"])
        receipt = publisher["archive_evidence"](intent, "broot", pair, historical)
        changed = {**intent, "authority_sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "does not match"):
            publisher["verify_archive_evidence"](
                receipt, changed, "broot", pair, self.signer, lambda *_, **_kw: historical)


if __name__ == "__main__":
    unittest.main()
