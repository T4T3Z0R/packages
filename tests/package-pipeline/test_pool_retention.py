import json
import random
import shutil
import subprocess
import unittest
from collections import Counter
from dataclasses import replace
from functools import partial
from unittest.mock import patch

import test_publication_preparation as fixtures
from package_release_contract import CONTRACTS
from pool_history import VerifiedMetadata, authenticate_pair, package_identity, read_signed_metadata
from pool_retention import load_policy, plan_retention, validate_policy
from publication_preparation import signature_path
from publisher_candidate import PreparationError, filename
from publisher_metadata import DATABASES, sign_detached, verify_signature
from publisher_pool import Asset, Inventory

POLICY_FILE = fixtures.ROOT / "arch/packages/retention.json"
RELEASE_ID = fixtures.RELEASE_ID


def signed_record(name, version, architecture=None, **content):
    if architecture is None:
        architecture = "any" if name == "gameshell" else "x86_64"
    return fixtures.entry(name, version, architecture, **content)


def identity(name, entry):
    return package_identity(name, entry.version, entry.architecture, entry.filename, entry.size,
                            entry.sha256, len(entry.signature), fixtures.sha(entry.signature))


class Pool:
    def __init__(self):
        self.assets = {}
        self.evidence = []

    @property
    def inventory(self):
        return Inventory(RELEASE_ID, self.assets.copy())

    def generation(self, family, version, *, names=None, source=None, add=True):
        if names is None:
            names = CONTRACTS[family].required
        entries = {name: signed_record(name, version) for name in names}
        if add:
            for name, asset in fixtures.assets_for(*entries.values()).items():
                if name not in self.assets:
                    self.assets[name] = replace(asset, id=len(self.assets) + 1)
        return VerifiedMetadata(source or f"{family}:{version}", tuple(
            identity(name, entry) for name, entry in entries.items()
        ))

    def history(self, family, *versions, **options):
        self.evidence.extend(self.generation(family, version, **options) for version in versions)

    def plan(self, current, predecessor=None, **options):
        args = dict(
            current=current, predecessor=current if predecessor is None else predecessor,
            legacy_enabled=False, historical=self.evidence,
        ) | options
        inventory = args.pop("inventory", self.inventory)
        return plan_retention(load_policy(POLICY_FILE), inventory, **args)


def statuses(plan, family="broot"):
    return {item.version: item.status for item in plan.generations if item.family == family}


def fixture_compare(left, right):
    """Order the integer-only fixtures. Native behavior has its own tests."""
    def key(version):
        epoch, _, remainder = ("0:" + version if ":" not in version else version).partition(":")
        return int(epoch), *(int(part) for part in remainder.split("-"))

    left_key, right_key = key(left), key(right)
    return (left_key > right_key) - (left_key < right_key)


class PolicyTests(fixtures.ScratchTests):
    def test_accepted_registry_and_nominal_capacity(self):
        counts = json.loads(POLICY_FILE.read_text())["previous_versions"]
        policy = load_policy(POLICY_FILE)
        self.assertEqual(len(policy.previous), 13)
        self.assertEqual(sum(len(contract.required) for contract in CONTRACTS.values()), 19)
        self.assertEqual(sum(len(contract.optional) for contract in CONTRACTS.values()), 11)
        self.assertEqual(Counter(counts.values()), {2: 20, 3: 10})
        self.assertEqual((policy.nominal_historical_versions, policy.nominal_assets), (70, 200))

    def test_schema_counts_and_registry_mismatch_rejected(self):
        for field, value in (("schema_version", True), ("schema_version", 2),
                             ("default_previous_versions", False), ("default_previous_versions", -1),
                             ("default_previous_versions", 2.0), ("previous_versions", []),
                             ("unexpected", None)):
            with self.subTest(field=field, value=value), self.assertRaises(PreparationError):
                validate_policy(json.loads(POLICY_FILE.read_text()) | {field: value})
        for name, value in (("broot", None), ("broot", True), ("broot", "2"), ("broot", 2.0),
                            ("broot", -1), ("unregistered", 2), ("ghostty-terminfo", 3)):
            data = json.loads(POLICY_FILE.read_text())
            if value is None:
                del data["previous_versions"][name]
            else:
                data["previous_versions"][name] = value
            with self.subTest(name=name, value=value), self.assertRaises(PreparationError):
                validate_policy(data)
        duplicate = self.root / "duplicate.json"
        duplicate.write_text('{"schema_version": 1, "schema_version": 1}')
        with self.assertRaisesRegex(PreparationError, "Duplicate"):
            load_policy(duplicate)


class PlanningTests(unittest.TestCase):
    def setUp(self):
        self.pool = Pool()
        comparator = patch("pool_retention.vercmp", side_effect=fixture_compare)
        comparator.start()
        self.addCleanup(comparator.stop)

    def test_split_generations_and_optional_member_consistency(self):
        family = "ghostty"
        active = self.pool.generation(family, "6-1")
        contract = CONTRACTS[family]
        self.pool.history(family, "5-1", names=contract.required[:-1] + contract.optional)
        self.pool.history(family, "4-1")
        self.pool.history(family, "3-1", "2-1", names=contract.required + contract.optional)
        plan = self.pool.plan(active, family=family)
        self.assertEqual(statuses(plan, family), {
            "2-1": "expired", "3-1": "retained", "4-1": "retained",
            "5-1": "incomplete", "6-1": "active",
        })
        incomplete = next(item for item in plan.generations if item.version == "5-1")
        self.assertEqual(incomplete.missing_required, ("ghostty-nautilus",))
        self.assertEqual(len(plan.eligible[0].assets), 10)
        self.assertEqual({item.name for item in plan.eligible[0].packages},
                         set(contract.required + contract.optional))
        self.assertTrue(any(asset.name.startswith("ghostty-debug-") for asset in plan.batch[0].assets))
        self.assertEqual(plan.unresolved_assets, ())

    def test_all_protection_sources_keep_exact_assets_and_family_companions(self):
        active = self.pool.generation("ghostty", "8-1", source="restoration-revision")
        self.pool.history("ghostty", "7-1", "6-1", "5-1")
        predecessor = self.pool.generation("ghostty", "2-1", names=("ghostty-terminfo",),
                                           source="verified-recovery-revision")
        legacy = self.pool.generation("ghostty", "1-1", names=("ghostty",), source="legacy-release")
        contract = CONTRACTS["ghostty"]
        self.pool.history("ghostty", "2-1", "1-1", names=contract.required + contract.optional)
        self.pool.history("ghostty", "8-1", names=contract.optional)
        plan = self.pool.plan(active, predecessor, legacy_enabled=True, legacy=legacy)
        self.assertEqual(statuses(plan, "ghostty"), {
            "1-1": "protected", "2-1": "protected", "5-1": "expired", "6-1": "retained",
            "7-1": "retained", "8-1": "active",
        })
        self.assertEqual(len(plan.protected_assets), 30)
        self.assertEqual(dict(plan.protection_sources), {
            "current": "restoration-revision", "predecessor": "verified-recovery-revision",
            "legacy": "legacy-release",
        })
        self.assertEqual(plan.eligible[0].version, "5-1")

    def test_protection_mismatch_rejects_entire_plan(self):
        active = self.pool.generation("broot", "7-1")
        predecessor = self.pool.generation("broot", "6-1")
        legacy = self.pool.generation("broot", "5-1")
        cases = ((active, "current"), (predecessor, "predecessor"), (legacy, "legacy"))
        for snapshot, role in cases:
            archive = snapshot.packages[0].filename
            for field, value in (("size", 10), ("state", "starter"), ("digest", None),
                                 ("digest", "sha256:" + "7" * 64), (None, None)):
                inventory = self.pool.inventory
                sig = archive + ".sig"
                if field is None:
                    del inventory.assets[sig]
                else:
                    inventory.assets[sig] = replace(inventory.assets[sig], **{field: value})
                with self.subTest(role=role, field=field, value=value), self.assertRaisesRegex(
                    PreparationError, f"Unresolved {role}"
                ):
                    self.pool.plan(active, predecessor, legacy_enabled=True, legacy=legacy,
                                   inventory=inventory)
        with self.assertRaisesRegex(PreparationError, "legacy protection"):
            self.pool.plan(active, predecessor, legacy_enabled=True)
        collision = self.pool.generation("broot", "1:7-1", source="conflicting-epoch", add=False)
        with self.assertRaisesRegex(PreparationError, "Contradictory protected"):
            self.pool.plan(active, collision)
        with self.assertRaisesRegex(PreparationError, "one protection source"):
            self.pool.plan(active, replace(predecessor, source=active.source))

    def test_incompatible_or_incomplete_active_split_family_rejected(self):
        main = self.pool.generation("wezterm", "3-1", names=("wezterm",))
        other = self.pool.generation("wezterm", "2-1", names=("wezterm-debug",))
        with self.assertRaisesRegex(PreparationError, "Incomplete active family"):
            self.pool.plan(main)
        with self.assertRaisesRegex(PreparationError, "Incompatible family versions"):
            self.pool.plan(replace(main, packages=main.packages + other.packages))

    def test_restored_active_preserves_newer_and_unanchored_families(self):
        active = self.pool.generation("broot", "5-1")
        self.pool.history("broot", "1-1", "2-1", "3-1", "6-1", "1:1-2")
        self.pool.history("yazi", "3-1")
        plan = self.pool.plan(active)
        self.assertEqual(statuses(plan), {
            "1-1": "expired", "2-1": "retained", "3-1": "retained", "5-1": "active",
            "6-1": "newer_than_active", "1:1-2": "newer_than_active",
        })
        self.assertEqual(statuses(plan, "yazi"), {"3-1": "no_active_version"})

    def test_native_equivalence_result_holds_family_and_collision_reports_assets(self):
        active = self.pool.generation("broot", "7-1")
        self.pool.history("broot", "1-1", "2-1", "3-1", "4-1", "04-1")
        self.pool.history("broot", "1:2-1", add=False)
        plan = self.pool.plan(active)
        self.assertEqual(plan.eligible, ())
        versions = statuses(plan)
        for version in ("2-1", "1:2-1", "4-1", "04-1"):
            self.assertEqual(versions[version], "ambiguous")
        conflicts = {item.asset.name: item.reason for item in plan.unresolved_assets}
        collision = filename("broot", "2-1", "x86_64")
        self.assertEqual(conflicts, {collision: "filename_collision", collision + ".sig": "filename_collision"})

    def test_unknown_and_unresolved_assets_preserved_and_family_scope_isolates_work(self):
        active = self.pool.generation("broot", "7-1")
        yazi = self.pool.generation("yazi", "7-1")
        active = replace(active, packages=active.packages + yazi.packages)
        self.pool.history("broot", "1-1", "2-1", "3-1")
        self.pool.generation("broot", "4-1")
        self.pool.generation("yazi", "4-1")
        orphan = filename("broot-debug", "99-1", "x86_64") + ".sig"
        self.pool.assets[orphan] = Asset(200, 10, "sha256:" + "0" * 64)
        self.pool.assets["SHA256SUMS"] = Asset(201, 20, None)
        self.pool.assets["starter"] = Asset(202, 0, None, "starter")
        plan = self.pool.plan(active, family="broot")
        self.assertEqual(plan.eligible, ())
        self.assertEqual(statuses(plan)["1-1"], "held")
        self.assertEqual({item.reason for item in plan.unresolved_assets}, {
            "unrecognized_asset", "unverified_remainder", "authentication_required",
        })
        self.assertEqual(len(plan.unassessed_assets), 2)
        self.assertEqual(len(plan.protected_assets), 4)

    def test_interrupted_split_generation_requires_independent_evidence_and_expiration(self):
        contract = CONTRACTS["wezterm"]
        active = self.pool.generation("wezterm", "8-1")
        self.pool.history("wezterm", "5-1", "4-1")
        older = self.pool.generation("wezterm", "2-1")
        primary, debug = older.packages
        survivor = debug.filename + ".sig"
        del self.pool.assets[primary.filename]
        del self.pool.assets[primary.filename + ".sig"]
        del self.pool.assets[debug.filename]
        unverified = self.pool.plan(active)
        self.assertEqual(unverified.eligible, ())
        self.assertEqual(unverified.unresolved_assets[0].asset.name, survivor)

        signed_evidence = (*self.pool.evidence, older)
        verified = self.pool.plan(active, historical=signed_evidence)
        self.assertEqual(statuses(verified, "wezterm")["2-1"], "expired_remainder")
        remainder, = verified.batch
        self.assertEqual([asset.name for asset in remainder.assets], [survivor])
        self.assertEqual(set(remainder.missing_required), set(contract.required))
        self.assertEqual(remainder.assets[0].id, self.pool.assets[survivor].id)
        self.assertEqual(verified.unresolved_assets, ())
        keep = self.pool.plan(active, historical=(self.pool.evidence[0], older))
        self.assertEqual(statuses(keep, "wezterm")["2-1"], "incomplete")
        self.assertEqual(keep.eligible, ())
        # A mismatched survivor stays unresolved even with the historical description.
        self.pool.assets[survivor] = replace(self.pool.assets[survivor], digest="sha256:" + "9" * 64)
        self.assertEqual(self.pool.plan(active, historical=signed_evidence).eligible, ())

    def test_unsigned_gap_cannot_become_expired_remainder(self):
        active = self.pool.generation("wezterm", "8-1")
        self.pool.history("wezterm", "4-1", "3-1")
        self.pool.history("wezterm", "1-1", names=("wezterm",))
        plan = self.pool.plan(active)
        self.assertEqual(statuses(plan, "wezterm")["1-1"], "incomplete")
        self.assertEqual(plan.eligible, ())

    def test_entire_generation_batch_and_300_asset_capacity(self):
        active = self.pool.generation("syncthing", "9-1")
        members = CONTRACTS["syncthing"]
        self.pool.history("syncthing", "1-1", "2-1", "3-1", "4-1", "5-1",
                          names=members.required + members.optional)
        for n in range(len(self.pool.assets), 300):
            self.pool.assets[f"extra-{n}"] = Asset(n + 1, 0, None, "starter")
        plan = self.pool.plan(active)
        self.assertEqual([item.version for item in plan.eligible], ["1-1", "2-1"])
        self.assertEqual([item.version for item in plan.batch], ["1-1"])
        self.assertEqual(len(plan.batch[0].assets), 12)
        self.assertEqual((plan.capacity.assets, plan.capacity.ceiling, plan.capacity.free,
                          plan.capacity.free_after_batch, plan.capacity.nominal_assets),
                         (300, 300, 0, 12, 200))
        self.assertEqual(self.pool.plan(active, batch_limit=11).batch, ())
        self.assertEqual(self.pool.plan(active, batch_limit=0).batch, ())
        for limit in (13, True, -1):
            with self.assertRaisesRegex(PreparationError, "Invalid retention batch limit"):
                self.pool.plan(active, batch_limit=limit)
        self.pool.assets["extra"] = Asset(301, 0, None, "starter")
        with self.assertRaisesRegex(PreparationError, "300-asset ceiling"):
            self.pool.plan(active)

    def test_duplicates_and_invalid_inventory_identity_rejected(self):
        active = self.pool.generation("broot", "4-1")
        self.pool.assets["duplicate"] = next(iter(self.pool.assets.values()))
        with self.assertRaisesRegex(PreparationError, "duplicate release asset"):
            self.pool.plan(active)
        with self.assertRaisesRegex(PreparationError, "complete release inventory"):
            self.pool.plan(active, inventory=Inventory(True, {}))

    def test_batch_skips_a_generation_that_cannot_fit_and_uses_remaining_capacity(self):
        b = self.pool.generation("broot", "9-1")
        s = self.pool.generation("syncthing", "9-1")
        y = self.pool.generation("yazi", "9-1")
        active = replace(b, packages=b.packages + s.packages + y.packages)
        self.pool.history("broot", "1-1", "2-1", "3-1")
        self.pool.history("yazi", "1-1", "2-1", "3-1")
        contract = CONTRACTS["syncthing"]
        self.pool.history("syncthing", "1-1", "2-1", "3-1", "4-1",
                          names=contract.required + contract.optional)
        plan = self.pool.plan(active)
        self.assertEqual([item.family for item in plan.eligible], ["broot", "syncthing", "yazi"])
        self.assertEqual([item.family for item in plan.batch], ["broot", "yazi"])

    def test_deterministic_records_batch_and_diagnostics_under_shuffled_inputs(self):
        active = self.pool.generation("broot", "8-1")
        self.pool.history("broot", "4-1", "2-1", "1-1", "5-1",
                          names=("broot", "broot-debug"))
        self.pool.assets["readme"] = Asset(250, 5, None)
        expected = self.pool.plan(active)
        self.assertEqual([item.version for item in expected.batch], ["1-1", "2-1"])
        randomizer = random.Random(3)
        items = list(self.pool.assets.items())
        for _ in range(8):
            randomizer.shuffle(items)
            randomizer.shuffle(self.pool.evidence)
            self.assertEqual(self.pool.plan(active, inventory=Inventory(RELEASE_ID, dict(items))), expected)


@unittest.skipUnless(shutil.which("bsdtar"), "requires bsdtar for package authentication")
class AuthenticationTests(fixtures.SigningFixture):
    def files(self, name="broot", version="2:3-1", arch="x86_64", *, archive=None, subkey=None):
        archive = self.root / (archive or filename(name, version, arch))
        payload, _ = fixtures.package_bytes(name, version, arch)
        archive.write_bytes(payload)
        signature = signature_path(archive)
        sign_detached(self.signing, archive, signature, subkey=subkey or self.subkey, passphrase=b"")
        assets = {
            path.name: Asset(i, path.stat().st_size, "sha256:" + fixtures.sha(path.read_bytes()))
            for i, path in enumerate((archive, signature), start=1)
        }
        return Inventory(RELEASE_ID, assets), archive, signature

    def test_local_pair_checks_all_bytes_and_uses_authenticated_epoch(self):
        inventory, archive, signature = self.files()
        record = authenticate_pair(inventory, archive, signature, self.verify)
        self.assertEqual(record.package.version, "2:3-1")
        self.assertEqual((record.package.filename, record.package.architecture), (archive.name, "x86_64"))
        self.assertEqual([asset.id for asset in record.assets], [1, 2])
        data = archive.read_bytes()
        archive.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(PreparationError, "SHA-256 differs"):
            authenticate_pair(inventory, archive, signature, self.verify)
        archive.write_bytes(data[:-1])
        with self.assertRaisesRegex(PreparationError, "size or file type differs"):
            authenticate_pair(inventory, archive, signature, self.verify)

    def test_untrusted_subkey_wrong_pair_and_invalid_signature(self):
        inventory, archive, signature = self.files(subkey=self.other_subkey)
        with self.assertRaisesRegex(PreparationError, "required signing subkey"):
            authenticate_pair(inventory, archive, signature, self.verify)
        with self.assertRaisesRegex(PreparationError, "exact registered"):
            authenticate_pair(inventory, archive, signature.with_name("something-else.sig"), self.verify)
        bad = b"not a detached signature"
        signature.write_bytes(bad)
        inventory.assets[signature.name] = Asset(2, len(bad), "sha256:" + fixtures.sha(bad))
        with self.assertRaisesRegex(PreparationError, "GnuPG operation failed"):
            authenticate_pair(inventory, archive, signature, self.verify)

    def test_valid_signature_requires_the_authorized_primary(self):
        inventory, archive, signature = self.files()
        wrong_primary = partial(verify_signature, self.verifying, subkey=self.subkey, primary="A" * 40)
        with self.assertRaisesRegex(PreparationError, "required signing subkey"):
            authenticate_pair(inventory, archive, signature, wrong_primary)

    def test_authenticated_metadata_must_agree_with_filename_and_registry(self):
        for name, version, arch, expected in (
            ("yazi", "3-1", "x86_64", "disagrees with filename"),
            ("broot", "4-1", "x86_64", "disagrees with filename"),
            ("broot", "3-1", "any", "Unregistered package or architecture"),
            ("unregistered", "3-1", "x86_64", "Unregistered package or architecture"),
        ):
            with self.subTest(name=name, version=version, arch=arch):
                inventory, archive, signature = self.files(
                    name, version, arch, archive=filename("broot", "3-1", "x86_64")
                )
                with self.assertRaisesRegex(PreparationError, expected):
                    authenticate_pair(inventory, archive, signature, self.verify)
                signature.unlink()

    def test_both_metadata_signatures_and_exact_embedded_digest_and_signature(self):
        inventory, archive, signature = self.files()
        entry = signed_record("broot", "2:3-1", payload=archive.read_bytes(), sig=signature.read_bytes())
        fixtures.metadata_archives(self.root, {"broot": entry})
        for db in DATABASES:
            payload = self.root / db
            self.sign(payload, signature_path(payload))
        snapshot = read_signed_metadata(self.root, self.verify, source="immutable-test-revision")
        plan = plan_retention(load_policy(POLICY_FILE), inventory, current=snapshot,
                              predecessor=snapshot, legacy_enabled=False)
        self.assertEqual(len(plan.protected_assets), 2)
        self.assertEqual(statuses(plan), {"2:3-1": "active"})
        payload = self.root / DATABASES[1]
        payload.write_bytes(payload.read_bytes() + b"tampered")
        with self.assertRaisesRegex(PreparationError, "GnuPG operation failed"):
            read_signed_metadata(self.root, self.verify, source="immutable-test-revision")

    def test_direct_authentication_fallback_and_stale_asset_identity(self):
        inventory, archive, signature = self.files()
        pool = Pool()
        pool.assets = inventory.assets
        active = pool.generation("broot", "3:9-1")
        pool.history("broot", "3:1-1", "3:2-1", "2:3-1")
        with patch("pool_retention.vercmp", side_effect=fixture_compare):
            self.assertEqual(pool.plan(active).eligible, ())
            record = authenticate_pair(pool.inventory, archive, signature, self.verify)
            plan = pool.plan(active, direct=(record,))
            self.assertEqual(statuses(plan)["2:3-1"], "expired")
            self.assertEqual(plan.eligible[0].assets, record.assets)
            pool.assets[signature.name] = replace(pool.assets[signature.name], id=999)
            with self.assertRaisesRegex(PreparationError, "differs from the supplied release"):
                pool.plan(active, direct=(record,))

    @unittest.skipUnless(shutil.which("repo-add") and shutil.which("vercmp"),
                         "requires native Arch repo-add and vercmp")
    def test_native_signed_repo_add_snapshot_supplies_historical_evidence(self):
        inventory, archive, signature = self.files()
        db = self.root / "t4t3z0r.db.tar.zst"
        subprocess.run(["repo-add", "--include-sigs", db, archive], check=True, capture_output=True)
        for name in DATABASES:
            payload = self.root / name
            payload.unlink()
            payload.with_name(name + ".tar.zst").rename(payload)
            self.sign(payload, signature_path(payload))
        snapshot = read_signed_metadata(self.root, self.verify, source="native-repo-add")
        pool = Pool()
        pool.assets = inventory.assets
        active = pool.generation("broot", "3:9-1")
        pool.history("broot", "3:1-1", "3:2-1")
        plan = pool.plan(active, historical=(*pool.evidence, snapshot))
        self.assertEqual([item.version for item in plan.eligible], ["2:3-1"])
        self.assertEqual([asset.name for asset in plan.batch[0].assets], [archive.name, signature.name])


@unittest.skipUnless(shutil.which("vercmp"), "requires native Arch vercmp")
class NativePlanningTests(unittest.TestCase):
    def test_planner_orders_epoch_and_pkgrel_and_holds_native_equivalents(self):
        pool = Pool()
        active = pool.generation("broot", "2:3-1")
        pool.history("broot", "99-9", "1:7-2", "1:7-10", "2:5-1")
        plan = pool.plan(active)
        self.assertEqual([item.version for item in plan.generations],
                         ["99-9", "1:7-2", "1:7-10", "2:3-1", "2:5-1"])
        self.assertEqual([item.version for item in plan.eligible], ["99-9"])
        self.assertEqual(statuses(plan)["2:5-1"], "newer_than_active")
        pool.history("broot", "1:07-10")
        self.assertEqual(pool.plan(active).eligible, ())
        self.assertEqual(statuses(pool.plan(active))["1:07-10"], "ambiguous")


if __name__ == "__main__":
    unittest.main()
