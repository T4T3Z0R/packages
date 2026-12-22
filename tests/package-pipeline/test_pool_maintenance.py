import io
import json
import os
import shutil
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import test_publication_admission as admission
import test_publication_orchestration as orchestration
import test_publication_preparation as fixtures
from package_release_contract import CONTRACTS
from pool_maintenance import (CompetingInventory, MaintenanceResult, maintain_pool,
                              run_maintenance, verify_target)
from pool_history import asset_identity
from publisher_pool import Inventory, parse_asset
from pool_maintenance_admission import JOB_ID, JOB_NAME, WORKFLOW
from pool_maintenance_evidence import EvidenceBlocked, MetadataHistory, SUPPORT_ASSETS, transition
from publication_preparation import metadata_bytes, signature_path
from publisher_candidate import PreparationError
from publisher_github import (
    API, MAINTENANCE_REST_LIMIT, METADATA_PATHS, METADATA_REF, REPO_PATH, BudgetError, GitHub, PublisherAPIError,
)
from publisher_metadata import DATABASES, MetadataRevision, git_blob
from publisher_public import PublicDeliveryError, PublicMetadata
from test_pool_retention import fixture_compare

PUBLISH = "Publish signed repository metadata [packages-r02-" + "1" * 32 + "]"
RESTORE = "Restore signed repository metadata [packages-r02-" + "2" * 32 + "]"


def oid(number):
    return f"{number:040x}"


def signatures(payload):
    return b"maintenance-test:" + git_blob(payload).encode()


class Service(orchestration.Service):
    def __init__(self):
        super().__init__()
        self.start()
        self.on_request = lambda request: None
        self.lose_on_delete = None
        self.inventory_reads = 0
        self.tighten_at_inventory = None
        self.admission_routes = {
            admission.ATTEMPT_URL: {
                "id": admission.RUN_ID, "run_attempt": admission.ATTEMPT,
                "repository": {"full_name": admission.REPO, "id": admission.REPOSITORY_ID},
                "head_repository": {"full_name": admission.REPO, "id": admission.REPOSITORY_ID},
                "event": "workflow_dispatch", "status": "in_progress", "conclusion": None,
                "head_branch": "main", "head_sha": self.revision, "path": WORKFLOW,
            },
            admission.JOBS_URL: {"total_count": 1, "jobs": [{
                "id": 987, "name": JOB_NAME, "run_id": admission.RUN_ID,
                "run_attempt": admission.ATTEMPT, "status": "in_progress", "conclusion": None,
                "head_sha": self.revision, "head_branch": "main",
            }]},
        }

    def start(self):
        with patch.dict(os.environ, GITHUB_TOKEN=admission.TOKEN):
            self.api = GitHub(opener=self.api_opener, maintenance=True)
        self.public = PublicMetadata(opener=self.public_opener, maintenance=True,
                                     monotonic=self.clock.read, sleep=self.clock.advance)
        self.main_reads = 0

    def authenticated(self, request, timeout):
        self.on_request(request)
        url = request.full_url
        if (request.get_method() == "GET"
                and url.startswith(f"{API}/{REPO_PATH}/releases/assets/")):
            identity = int(url.rsplit("/", 1)[1])
            for record in self.assets.values():
                if record["id"] == identity:
                    return admission.response(url, record)
            return admission.response(url, status=404)

        if "/compare/" in url:
            left, right = url.split("/compare/")[1].split("?")[0].split("...")
            cursor = right
            distance = 0
            while cursor is not None and cursor != left:
                parents = self.commits[cursor]["parents"]
                cursor = parents[0]["sha"] if parents else None
                distance += 1
            return admission.response(url, {
                "status": "ahead" if cursor == left else "diverged", "ahead_by": distance, "behind_by": 0,
                "base_commit": {"sha": left}, "merge_base_commit": {"sha": cursor},
            })
        if request.get_method() == "DELETE":
            self.lose_deletion = self.lose_on_delete == len(self.attempted_deletes) + 1
        handle = super().authenticated(request, timeout)
        if url.endswith("/releases/tags/arch-repo"):
            self.inventory_reads += 1
            if self.inventory_reads == self.tighten_at_inventory:
                handle.headers.replace_header("X-RateLimit-Used", "998")
                handle.headers.replace_header("X-RateLimit-Remaining", "4002")
        return handle


def restoration_message(source, files):
    # Use the real producer, not a duplicated receipt schema.
    revision = MetadataRevision(source, (), PUBLISH, orchestration.tree_for(files))
    return RESTORE + "\n\n" + orchestration.restoration_receipt(revision, files)


class RestorationReceiptTests(unittest.TestCase):
    def setUp(self):
        self.service = Service()
        self.service.api.admit_capacity()
        self.files = dict.fromkeys(METADATA_PATHS, b"restored bytes")
        self.service.add_revision(oid(1), dict.fromkeys(METADATA_PATHS, b"previous"), (), PUBLISH)
        self.service.add_revision(oid(2), self.files, (oid(1),), PUBLISH)
        for n in range(3, 14):
            self.service.add_revision(oid(n), dict.fromkeys(METADATA_PATHS, str(n).encode()),
                                      (oid(n - 1),), PUBLISH)
        self.message = restoration_message(oid(2), self.files)
        self.service.add_revision(oid(14), self.files, (oid(13),), self.message)
        self.history = MetadataHistory(self.service.api, self.service.public, None, None)

    def predecessor(self):
        return self.history.predecessor(self.history.revision(oid(14)), self.files)

    def test_distant_source_and_shared_comparison_budget(self):
        previous, source = self.predecessor()
        self.assertEqual((previous.oid, source), (oid(1), oid(2)))
        self.assertEqual(set(self.history.revisions), {oid(n) for n in (1, 2, 13, 14)})
        self.assertEqual(self.service.api.report()["rest_attempts"], 9)
        # Explicit overlapping nominations reuse the independently verified
        # receipt comparison, but still go through snapshot authentication.
        with patch.object(self.history, "snapshot", return_value=("authenticated", None)) as snapshot:
            for n in (1, 2, 9, 10, 11, 12, 13):
                self.assertEqual(self.history.approved_history(oid(n), oid(14)), "authenticated")
            self.assertEqual(snapshot.call_count, 7)
        self.assertEqual(len(self.history.revisions), 8)
        self.assertEqual(self.service.api.report()["rest_attempts"], 23)

    def test_malformed_or_contradictory_receipts_fail_without_legacy_fallback(self):
        body = json.loads(self.message.split("\n\n", 1)[1])
        self.service.add_revision(oid(99), self.files, (), PUBLISH)
        cases = [body | {"source": oid(n)} for n in (3, 13, 14, 99)]
        cases += [body | {"metadata": {}}, body | {"schema": "unknown"},
                  body | {"metadata": dict.fromkeys(METADATA_PATHS, "0" * 64)}]
        messages = [RESTORE + "\n\n" + json.dumps(case) for case in cases]
        messages += [RESTORE + "\n\n{",
                     self.message.replace('"source":', '"source":"' + oid(99) + '","source":')]
        for message in messages:
            with self.subTest(message=message):
                self.service.start()
                self.service.api.admit_capacity()
                self.service.commits[oid(14)]["message"] = message
                self.history = MetadataHistory(self.service.api, self.service.public, None, None)
                with self.assertRaises((PreparationError, admission.AdmissionError)):
                    self.predecessor()
                self.assertFalse(self.service.attempted_deletes)

    def test_unrelated_tree_and_failed_comparison_block(self):
        tree = self.service.trees[self.service.commits[oid(2)]["tree"]["sha"]]["tree"]
        unrelated = next(entry for entry in tree if entry["path"] == "README.md")
        unrelated["sha"] = "b" * 40
        with self.assertRaisesRegex(EvidenceBlocked, "restoration_source_unestablished"):
            self.predecessor()
        unrelated["sha"] = "a" * 40
        self.service.start()
        self.service.api.admit_capacity()
        self.history = MetadataHistory(self.service.api, self.service.public, None, None)

        def fail(request):
            if "/compare/" in request.full_url:
                raise TimeoutError()

        self.service.on_request = fail
        with self.assertRaises(PublisherAPIError):
            self.predecessor()
        self.assertFalse(self.service.attempted_deletes)

    def test_legacy_fallback_remains_bounded(self):
        self.service.commits[oid(14)]["message"] = RESTORE
        with self.assertRaisesRegex(EvidenceBlocked, "metadata_revision_limit"):
            self.predecessor()

    def test_nested_restoration_receipts(self):
        # A later restoration can restore an earlier restoration, not just a publication.
        self.service.add_revision(oid(15), dict.fromkeys(METADATA_PATHS, b"superseded"), (oid(14),), PUBLISH)
        self.service.add_revision(oid(16), self.files, (oid(15),), restoration_message(oid(14), self.files))
        previous, source = self.history.predecessor(self.history.revision(oid(16)), self.files)
        self.assertEqual((previous.oid, source), (oid(1), oid(2)))
        self.assertEqual(len(self.history.revisions), 6)


class Scenario(fixtures.ScratchTests):
    def setUp(self):
        super().setUp()
        self.service = Service()
        self.event = self.root / "event.json"
        self.fixture_verify = self.verify_fixture
        self.fixture_sign = lambda payload, signature: signature.write_bytes(signatures(payload.read_bytes()))
        self.inputs = dict(maintain=True, delete=True, expected_revision=self.service.revision,
                           expected_current_head=oid(9), family="broot")
        self.environ = {
            "GITHUB_REPOSITORY": admission.REPO, "GITHUB_REPOSITORY_ID": str(admission.REPOSITORY_ID),
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": f"{admission.REPO}/{WORKFLOW}@refs/heads/main",
            "GITHUB_SHA": self.service.revision, "GITHUB_WORKFLOW_SHA": self.service.revision, "GITHUB_JOB": JOB_ID,
            "GITHUB_EVENT_PATH": str(self.event), "GITHUB_RUN_ID": str(admission.RUN_ID),
            "GITHUB_RUN_ATTEMPT": str(admission.ATTEMPT),
        }
        self.policy = (fixtures.ROOT / "arch/packages/retention.json").read_text()
        git = patch("pool_maintenance_admission.git", side_effect=self.git_fixture)
        reader = patch("pool_maintenance.git", return_value=self.policy)
        verifier = patch("pool_maintenance.verification_keyring", side_effect=lambda *a, **k: self.fixture_verify)
        for mock in (git, reader, verifier):
            mock.start()
            self.addCleanup(mock.stop)

    def git_fixture(self, root, *args, timeout):
        return {"--show-toplevel": str(root), "HEAD": self.service.revision,
                "--untracked-files=all": ""}[args[-1]]

    @staticmethod
    def verify_fixture(payload, signature):
        if signature.read_bytes() != signatures(payload.read_bytes()):
            raise PreparationError("Fixture signature invalid")

    def entries(self, version, *, family=None, optional=False):
        contract = CONTRACTS[family or self.inputs["family"]]
        names = contract.required + (contract.optional if optional else ())
        return {name: fixtures.entry(name, version, contract.architecture,
                                     payload=f"{name} {version}".encode()) for name in names}

    def add_entries(self, entries):
        for entry in entries.values():
            self.service.add_asset(entry.filename, entry.size, "sha256:" + entry.sha256)
            self.service.add_asset(entry.filename + ".sig", len(entry.signature),
                                   "sha256:" + fixtures.sha(entry.signature))

    def files(self, entries):
        sd = self.root / "fixture-metadata"
        sd.mkdir(exist_ok=True)
        fixtures.metadata_archives(sd, entries)
        for name in DATABASES:
            signature_path(sd / name).unlink(missing_ok=True)
            self.fixture_sign(sd / name, signature_path(sd / name))
        return metadata_bytes(sd)

    def revision(self, number, version=None, *, parent=None, message=PUBLISH, entries=None, add=True):
        if entries is None:
            entries = self.entries(version)
        if add:
            self.add_entries(entries)
        files = self.files(entries)
        self.service.add_revision(oid(number), files, (oid(parent),) if parent is not None else (), message)
        return files

    def legacy(self, files):
        for path, data in files.items():
            name = Path(path).name
            identity = self.service.assets.get(name, {}).get("id")
            self.service.add_asset(name, len(data), "sha256:" + fixtures.sha(data), identity=identity, data=data)
        for name in SUPPORT_ASSETS - {Path(path).name for path in files}:
            if name not in self.service.assets:
                self.service.add_asset(name, 1, "sha256:" + "0" * 64)

    def direct_package(self, version):
        contents, _ = fixtures.package_bytes("broot", version, "x86_64")
        path = self.root / "local-payload"
        path.write_bytes(contents)
        sig = signature_path(path)
        self.fixture_sign(path, sig)
        signed = sig.read_bytes()
        entry = fixtures.entry("broot", version, payload=contents, sig=signed)
        self.add_entries({"broot": entry})
        self.service.delivery[entry.filename] = contents
        self.service.delivery[entry.filename + ".sig"] = signed
        return entry

    def chain(self, *, oldest=True):
        if oldest:
            self.revision(6, "1-1")
        self.revision(7, "2-1", parent=6 if oldest else None)
        self.revision(8, "3-1", parent=7)
        current = self.revision(9, "4-1", parent=8)
        self.legacy(current)
        self.service.head = oid(9)

    def receipt_message(self, version):
        entries = self.entries(version)
        approved = orchestration.ApprovedSource(
            package="broot",
            revision=self.service.revision,
            selected_source="fixture",
            run_id=7,
            run_attempt=1,
            artifact_id=9,
            artifact_digest="sha256:" + "a" * 64,
            archive_size=100,
            recipe_version=version,
        )
        candidates = {
            name: SimpleNamespace(path=Path(entry.filename), sha256=entry.sha256)
            for name, entry in entries.items()
        }
        body = orchestration.publication_receipt(
            SimpleNamespace(approved=approved, candidates=candidates)
        )
        return PUBLISH + "\n\n" + body

    def prepare_dispatch(self):
        self.event.write_text(json.dumps({
            "ref": "main", "workflow": Path(WORKFLOW).name,
            "repository": {"full_name": admission.REPO, "id": admission.REPOSITORY_ID},
            "inputs": {key: json.dumps(value) if key == "historical_revisions" or type(value) is bool else value
                       for key, value in self.inputs.items()},
        }))
        return dict(root=self.root, inputs=self.inputs, environ=self.environ,
                    api=self.service.api, public=self.service.public)


@unittest.skipUnless(shutil.which("zstd") and shutil.which("bsdtar"), "requires zstd and bsdtar fixtures")
class MaintenanceTests(Scenario):
    def setUp(self):
        super().setUp()
        comparator = patch("pool_retention.vercmp", side_effect=fixture_compare)
        comparator.start()
        self.addCleanup(comparator.stop)

    def run_pool(self, **overrides):
        options = self.prepare_dispatch() | overrides
        return maintain_pool(**options)

    def test_exact_plan_is_emitted_before_delete_and_support_assets_are_reported(self):
        self.chain()
        output = io.StringIO()
        old = [record["id"] for name, record in self.service.assets.items() if name.startswith("broot-1-1-")]

        def check(request):
            if request.get_method() == "DELETE":
                self.assertEqual(json.loads(output.getvalue())["expected_head"], oid(9))

        self.service.on_request = check
        result = self.run_pool(plan_output=output)
        self.assertTrue(result.verified)
        self.assertEqual(result.outcome, "verified_completion")
        self.assertEqual(self.service.attempted_deletes, old)
        self.assertEqual([item["id"] for item in result.deleted], old)
        self.assertEqual({item["name"] for item in result.support_assets}, SUPPORT_ASSETS)
        self.assertEqual(result.plan["unresolved"], [])
        self.assertEqual(result.plan["protection_sources"]["predecessor"], oid(8))
        self.assertEqual(result.requests["graphql_mutation_attempts"], 0)
        self.assertEqual(result.requests["rest_attempts"], 28)
        self.assertEqual(result.requests["immutable_downloads"], 16)
        self.assertEqual(result.requests["historical_downloads"], 0)
        self.assertNotIn("ticket=example", repr(result))

    def test_receipt_bearing_publication_allows_verified_maintenance(self):
        self.chain()
        self.service.commits[oid(9)]["message"] = self.receipt_message("4-1")
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_completion")
        self.assertEqual(result.predecessor, oid(8))
        self.assertEqual(len(result.deleted), 2)
        self.assertEqual({item["name"] for item in result.deleted}, {
            "broot-1-1-x86_64.pkg.tar.zst", "broot-1-1-x86_64.pkg.tar.zst.sig",
        })

    def test_transition_recognizes_only_supported_message_formats(self):
        receipt = self.receipt_message("4-1")
        for message, expected in (
            (PUBLISH, "Publish"), (RESTORE, "Restore"), (receipt, "Publish"),
            (receipt + "\n", "Publish"), (PUBLISH + "\n\nnot JSON", None),
            (PUBLISH + '\n\n{"schema":"unknown"}', None),
            (PUBLISH + "\n\n[]", None), (RESTORE + "\n\n{}", None),
            ("Unrelated commit\n\n" + receipt, None),
        ):
            with self.subTest(message=message):
                self.assertEqual(transition(SimpleNamespace(message=message)), expected)

    def test_admission_refuses_untyped_inputs_wrong_context_and_legacy_override(self):
        for key, value in (("maintain", "true"), ("delete", "true"), ("legacy_enabled", False),
                           ("family", "broot-debug"), ("expected_current_head", "main")):
            with self.subTest(key=key):
                options = self.prepare_dispatch()
                options["inputs"] = self.inputs | {key: value}
                result = maintain_pool(**options)
                self.assertEqual(result.outcome, "admission_failed")
                self.assertEqual(result.requests["rest_attempts"], 0)
        self.environ["GITHUB_JOB"] = "some-other-job"
        self.assertEqual(self.run_pool().outcome, "admission_failed")
        self.assertEqual(self.service.attempted_deletes, [])

    def test_event_and_active_job_must_match_exact_attempt(self):
        options = self.prepare_dispatch()
        event = json.loads(self.event.read_text())
        event["inputs"]["delete"] = 1
        self.event.write_text(json.dumps(event))
        self.assertEqual(maintain_pool(**options).requests["rest_attempts"], 0)
        self.service.admission_routes[admission.JOBS_URL]["jobs"][0]["run_attempt"] += 1
        result = self.run_pool()
        self.assertEqual(result.outcome, "admission_failed")
        self.assertEqual(result.requests["rest_attempts"], 2)

    def test_restoration_protects_preceding_distinct_state_and_preserves_newer_version(self):
        self.chain()
        self.service.commits[oid(9)]["message"] = self.receipt_message("4-1")
        self.revision(10, "5-1", parent=9, message=self.receipt_message("5-1"))
        self.service.add_revision(oid(11), self.service.files[oid(9)], (oid(10),), RESTORE)
        self.service.head = self.inputs["expected_current_head"] = oid(11)
        self.inputs["historical_revisions"] = [oid(10)]
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_completion")
        self.assertEqual(result.predecessor, oid(8))
        self.assertEqual(result.plan["restoration_source"], oid(9))
        self.assertIn(("5-1", "newer_than_active"),
                      [(item["version"], item["status"]) for item in result.plan["generations"]])
        self.assertTrue(any(name.startswith("broot-5-1-") for name in self.service.assets))

    def test_distant_receipt_protects_exact_signed_predecessor(self):
        self.chain()
        for n in range(10, 19):
            self.revision(n, f"{n}-1", parent=n - 1, add=False)
        files = self.service.files[oid(9)]
        self.service.add_revision(oid(19), files, (oid(18),), restoration_message(oid(9), files))
        self.service.head = self.inputs["expected_current_head"] = oid(19)
        self.inputs["historical_revisions"] = [oid(9)]
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_completion", result.reason)
        self.assertEqual(result.predecessor, oid(8))
        self.assertEqual(result.restoration_source, oid(9))
        self.assertEqual(result.historical_revisions, [oid(9), oid(7), oid(6)])
        self.assertTrue(any(name.startswith("broot-3-1-") for name in self.service.assets))
        self.assertEqual({item["name"] for item in result.deleted}, {
            "broot-1-1-x86_64.pkg.tar.zst", "broot-1-1-x86_64.pkg.tar.zst.sig",
        })

    def test_restoration_does_not_exceed_ancestry_bound_or_skip_unavailable_intermediate(self):
        self.chain()
        for n in range(10, 19):
            self.revision(n, f"{n}-1", parent=n - 1, add=False)
        self.service.add_revision(oid(19), self.service.files[oid(9)], (oid(18),), RESTORE)
        self.service.head = self.inputs["expected_current_head"] = oid(19)
        self.assertEqual(self.run_pool().reason, "metadata_revision_limit")
        self.assertEqual(self.service.attempted_deletes, [])
        self.service.start()

        def fail(request):
            if request.full_url.endswith("/git/commits/" + oid(17)):
                raise TimeoutError()

        self.service.on_request = fail
        self.assertEqual(self.run_pool().reason, "recovery_predecessor_unverified")
        self.assertEqual(self.service.attempted_deletes, [])

    def test_indeterminate_predecessor_missing_assets_or_bad_signature_stop(self):
        for effect in ("missing_asset", "bad_signature", "unavailable"):
            with self.subTest(effect=effect):
                self.setUp()
                self.chain()
                if effect == "missing_asset":
                    self.service.assets.pop(next(name for name in self.service.assets if name.startswith("broot-3-1-")))
                else:
                    prefix = "/git/commits/" if effect == "unavailable" else "/raw-placeholder/"

                    def fail(request):
                        if prefix + oid(8) in request.full_url:
                            raise TimeoutError()

                    self.service.on_request = fail
                    if effect == "bad_signature":
                        original = self.service.files[oid(8)]
                        self.service.add_revision(oid(8), original | {"x86_64/t4t3z0r.db.sig": b"bad"}, (oid(7),), PUBLISH)
                self.assertFalse(self.run_pool().verified)
                self.assertEqual(self.service.attempted_deletes, [])

    def test_bootstrap_and_unattributable_restoration_stop(self):
        files = self.revision(9, "4-1", message="Seed metadata")
        self.legacy(files)
        self.service.head = oid(9)
        result = self.run_pool()
        self.assertEqual(result.reason, "recovery_predecessor_unestablished")
        self.assertEqual(self.service.attempted_deletes, [])

    def test_legacy_tampering_and_exact_protection_of_old_generation(self):
        self.chain()
        self.legacy(self.service.files[oid(6)])
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_noop")
        self.assertEqual(self.service.attempted_deletes, [])
        self.service.start()
        self.service.delivery["t4t3z0r.db.sig"] += b"tampered"
        self.assertFalse(self.run_pool().verified)
        self.assertEqual(self.service.attempted_deletes, [])

    def test_inspect_and_legitimate_noop_are_distinct_from_blocked_exit(self):
        self.chain(oldest=False)
        self.inputs["delete"] = False
        report = io.StringIO()
        self.assertEqual(run_maintenance(output=report, **self.prepare_dispatch()), 0)
        self.assertEqual(json.loads(report.getvalue())["reason"], "inspection_only")
        self.service.start()
        self.inputs["delete"] = True
        self.assertEqual(self.run_pool().reason, "no_eligible_assets")
        self.service.start()
        orphan = "broot-1-1-x86_64.pkg.tar.zst.sig"
        data = self.service.add_asset(orphan, 5, "sha256:" + "f" * 64)
        report = io.StringIO()
        self.assertEqual(run_maintenance(output=report, **self.prepare_dispatch()), 1)
        result = json.loads(report.getvalue())
        self.assertEqual(result["outcome"], "blocked")
        self.assertEqual(result["plan"]["unresolved"][0]["id"], data["id"])
        self.assertTrue(result["owner_attention"])
        self.assertEqual(self.service.attempted_deletes, [])

    def test_stale_head_before_first_delete_and_after_a_confirmed_delete(self):
        self.chain()
        self.service.head = oid(10)
        self.assertEqual(self.run_pool().outcome, "unexpected_competing_state")
        self.assertEqual(self.service.attempted_deletes, [])
        self.service.start()
        self.service.head = oid(9)
        self.service.head_moves_on_delete = True
        result = self.run_pool()
        self.assertEqual(result.outcome, "unexpected_competing_state")
        self.assertEqual(len(result.deleted), 1)
        self.assertEqual(len(result.remaining), 1)
        self.assertEqual(len(self.service.attempted_deletes), 1)

    def test_head_changes_after_plan_before_deletion(self):
        self.chain()
        reads = 0

        def change(request):
            nonlocal reads
            if request.full_url.endswith(METADATA_REF):
                reads += 1
                if reads == 3:
                    self.service.head = oid(10)

        self.service.on_request = change
        result = self.run_pool()
        self.assertEqual(result.outcome, "unexpected_competing_state")
        self.assertTrue(result.plan["batch"])
        self.assertEqual(self.service.attempted_deletes, [])

    def test_renamed_or_replaced_target_is_not_substituted(self):
        self.chain()
        name = next(name for name in self.service.assets if name.startswith("broot-1-1-"))
        identity = self.service.assets[name]["id"]

        def change(request):
            if (request.get_method() == "GET"
                    and request.full_url.endswith(f"/releases/assets/{identity}")):
                record = self.service.assets[name]
                record["id"] += 1_000_000
                record["url"] = f"{API}/{REPO_PATH}/releases/assets/{record['id']}"

        self.service.on_request = change
        result = self.run_pool()
        self.assertEqual(result.outcome, "unexpected_competing_state")
        self.assertEqual(len(result.conflicting), 1)
        self.assertEqual(result.conflicting[0]["expected"]["id"], identity)
        self.assertIsNone(result.conflicting[0]["observed"])
        self.assertEqual(self.service.attempted_deletes, [])

    def test_unrelated_change_is_detected_at_final_inventory(self):
        self.chain()

        def change(request):
            if request.get_method() == "DELETE" and not self.service.attempted_deletes:
                self.service.add_asset("foreign-extra", 1, None, identity=999999)

        self.service.on_request = change
        result = self.run_pool()
        self.assertEqual(result.outcome, "unexpected_competing_state")
        self.assertEqual(len(result.deleted), 2)
        self.assertIn("foreign-extra", self.service.assets)
        self.assertEqual([item["name"] for item in result.conflicting], ["foreign-extra"])
        self.assertNotIn(999999, self.service.attempted_deletes)

    def test_ambiguous_delete_still_present_halts_without_retry(self):
        self.chain()
        self.service.deletion_fails = True
        result = self.run_pool()
        self.assertEqual((result.outcome, result.reason), ("blocked", "ambiguous_deletion_unresolved"))
        self.assertEqual(len(result.uncertain), 1)
        self.assertEqual(len(self.service.attempted_deletes), 1)

    def test_lost_delete_and_failed_reconciliation_preserves_uncertain_identity(self):
        self.chain()
        self.service.lose_on_delete = 1

        def fail(request):
            if self.service.attempted_deletes and request.full_url.endswith("/releases/tags/arch-repo"):
                raise TimeoutError()

        self.service.on_request = fail
        result = self.run_pool()
        self.assertEqual((result.outcome, result.reason), ("blocked", "ambiguous_deletion_unresolved"))
        self.assertEqual(len(result.uncertain), 1)
        self.assertEqual(result.uncertain[0]["id"], self.service.attempted_deletes[0])
        self.assertEqual(len(self.service.attempted_deletes), 1)

    def test_interrupted_pair_and_split_batch_use_fresh_signed_remainder_evidence(self):
        for family, boundary, total in (("broot", 1, 2), ("syncthing", 3, 12)):
            with self.subTest(family=family, boundary=boundary):
                self.setUp()
                self.inputs["family"] = family
                self.revision(5, "1-1", entries=self.entries("1-1", optional=True)
                              if family == "syncthing" else self.entries("1-1"))
                self.revision(6, "2-1", parent=5)
                self.revision(7, "3-1", parent=6)
                self.revision(8, "4-1", parent=7)
                self.legacy(self.revision(9, "5-1", parent=8))
                self.service.head = oid(9)
                self.service.lose_on_delete = boundary
                first = self.run_pool()
                self.assertEqual((first.outcome, len(first.deleted)), ("partial_maintenance", boundary))
                first_ids = tuple(self.service.attempted_deletes)
                self.service.start()
                self.service.lose_on_delete = None
                second = self.run_pool()
                self.assertEqual(second.outcome, "verified_completion")
                self.assertEqual(second.plan["batch"][0]["status"], "expired_remainder")
                self.assertEqual(len(second.deleted), total - boundary + (2 if family == "broot" else 0))
                self.assertTrue(set(first_ids).isdisjoint(item["id"] for item in second.deleted))

    def test_direct_pair_precheck_and_actual_streaming_delivery_failure(self):
        self.chain(oldest=False)
        for n in range(7):
            self.add_entries(self.entries(f"{n + 10}-1"))
        result = self.run_pool()
        self.assertEqual((result.reason, result.requests["historical_downloads"]), ("historical_pair_limit", 0))
        for name in list(self.service.assets):
            if name.startswith(tuple(f"broot-{n}-" for n in range(11, 17))):
                del self.service.assets[name]
        payload = next(name for name in self.service.assets if name.startswith("broot-10-") and not name.endswith(".sig"))
        sig = payload + ".sig"
        self.service.assets[payload]["size"] = 2 * 1024**3 - 1
        self.assertGreater(self.service.assets[sig]["size"], 1)
        self.service.start()
        self.assertEqual(self.run_pool().reason, "historical_byte_limit")
        self.service.assets[payload]["size"] = 10
        self.service.delivery[payload] = b"truncated"
        self.service.start()
        result = self.run_pool()
        self.assertEqual(result.reason, "historical_delivery_mismatch")
        self.assertEqual(result.evidence_asset["name"], payload)
        self.assertEqual(self.service.attempted_deletes, [])

    def test_direct_authentication_streams_exact_package_and_signature_into_private_files(self):
        self.chain(oldest=False)
        entry = self.direct_package("1-1")
        self.service.redirect_hosts = ["release-assets.githubusercontent.com", "objects.githubusercontent.com"]
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_completion", result.reason)
        self.assertEqual(result.requests["historical_downloads"], 2)
        self.assertEqual(result.requests["historical_allocated_bytes"], entry.size + len(entry.signature))
        self.assertEqual([item["name"] for item in result.deleted], [entry.filename, entry.filename + ".sig"])

    def test_local_budget_refusal_preserves_release(self):
        self.chain()
        self.service.api._rest_limit = 10
        result = self.run_pool()
        self.assertEqual(result.reason, "api_budget_exhausted")
        self.assertEqual(result.requests["rest_attempts"], 3)
        self.assertFalse(result.verified)
        self.assertEqual(self.service.attempted_deletes, [])

    def test_lower_reported_quota_does_not_invalidate_local_maintenance_budget(self):
        self.chain()
        self.service.tighten_at_inventory = 2
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_completion")
        self.assertTrue(result.plan["batch"])
        self.assertEqual(len(self.service.attempted_deletes), 2)

    def test_invalid_delete_quota_preserves_confirmed_or_uncertain_identity(self):
        for delete_ok in (True, False):
            for header in (None, "invalid"):
                with self.subTest(delete_ok=delete_ok, header=header):
                    self.setUp()
                    self.chain()
                    self.service.deletion_fails = not delete_ok

                    def reply(request, timeout):
                        handle = self.service.authenticated(request, timeout)
                        if request.get_method() == "DELETE":
                            admission.set_quota_header(handle, "Remaining", header)
                        return handle

                    self.service.api_opener.open = reply
                    result = self.run_pool()
                    self.assertEqual(result.outcome, "verified_completion" if delete_ok else "blocked")
                    self.assertEqual(result.requests["maintenance_delete_attempts"], 2 if delete_ok else 1)
                    deletes = [a for a in result.requests["attempts"] if a["status"] == (204 if delete_ok else 503)]
                    self.assertEqual(deletes[0]["rate_limit"]["Remaining"],
                                     "missing" if header is None else "malformed")
                    identity = self.service.attempted_deletes[0]
                    self.assertEqual([item["id"] for item in result.deleted],
                                     self.service.attempted_deletes if delete_ok else [])
                    self.assertEqual([item["id"] for item in result.uncertain], [] if delete_ok else [identity])
                    self.assertEqual(len(result.remaining), 0 if delete_ok else 2)
                    self.assertEqual(any(asset["id"] == identity for asset in self.service.assets.values()),
                                     not delete_ok)

    def test_malformed_duplicate_or_excessive_nominations_fail_at_admission(self):
        for value in (oid(6), ["main"], [60], [oid(9)], [oid(6), oid(6)], [oid(n) for n in range(10, 18)]):
            with self.subTest(value=value):
                self.inputs["historical_revisions"] = value
                result = self.run_pool()
                self.assertEqual(result.outcome, "admission_failed")
                self.assertEqual(result.requests["rest_attempts"], 0)
        self.inputs.pop("historical_revisions")
        self.inputs["historical_revision"] = oid(6)
        self.assertEqual(self.run_pool().outcome, "admission_failed")
        self.assertEqual(self.service.attempted_deletes, [])

    def test_nominations_must_match_the_dispatch_json_array(self):
        self.inputs["historical_revisions"] = [oid(6), oid(7)]
        options = self.prepare_dispatch()
        event = json.loads(self.event.read_text())
        for value in ("[", json.dumps([oid(7), oid(6)]), [oid(6), oid(7)]):
            with self.subTest(value=value):
                event["inputs"]["historical_revisions"] = value
                self.event.write_text(json.dumps(event))
                result = maintain_pool(**options)
                self.assertEqual(result.outcome, "admission_failed")
                self.assertEqual(result.requests["rest_attempts"], 0)
        self.assertEqual(self.service.attempted_deletes, [])

    def test_all_nominated_revisions_must_be_verified_ancestors(self):
        self.chain()
        self.revision(10, "5-1", add=False)
        self.inputs["historical_revisions"] = [oid(6), oid(10)]
        result = self.run_pool()
        self.assertEqual(result.reason, "approved_historical_revision_unverified")
        self.assertEqual(result.historical_revisions, [oid(6)])
        self.assertEqual(self.service.attempted_deletes, [])

    def test_nomination_requires_matching_immutable_blobs_and_signatures(self):
        for change_blob in (True, False):
            with self.subTest(change_blob=change_blob):
                self.setUp()
                self.chain()
                self.inputs["historical_revisions"] = [oid(6)]
                if change_blob:
                    self.service.files[oid(6)]["x86_64/t4t3z0r.db.sig"] = b"changed"
                else:
                    files = self.service.files[oid(6)] | {"x86_64/t4t3z0r.db.sig": b"invalid"}
                    self.service.add_revision(oid(6), files, (), PUBLISH)
                result = self.run_pool()
                self.assertEqual(result.reason, "approved_historical_revision_unverified")
                self.assertEqual(result.historical_revisions, [])
                self.assertEqual(self.service.attempted_deletes, [])

    def test_nominations_share_revision_budget_with_restoration_chain(self):
        for n in range(1, 11):
            self.revision(n, f"{n}-1", parent=n - 1 if n > 1 else None)
        self.legacy(self.service.files[oid(9)])
        self.service.add_revision(oid(11), self.service.files[oid(9)], (oid(10),), RESTORE)
        self.service.head = self.inputs["expected_current_head"] = oid(11)
        self.inputs["historical_revisions"] = [oid(n) for n in range(1, 6)]
        result = self.run_pool()
        self.assertEqual(result.reason, "metadata_revision_limit")
        self.assertEqual(result.predecessor, oid(8))
        self.assertEqual(result.historical_revisions, [])
        self.assertEqual(self.service.attempted_deletes, [])

    def test_several_older_snapshots_resolve_split_family_outside_recent_history(self):
        self.inputs["family"] = "ghostty"
        for n in range(1, 5):
            active = self.entries(f"{n}-1", optional=True)
            self.revision(n, parent=n - 1 if n > 1 else None, entries=active)
        for n in range(5, 13):
            other = self.entries(f"{n}-1", family="broot")
            self.add_entries(other)
            files = self.revision(n, parent=n - 1, entries=active | other, add=False)
        self.legacy(files)
        self.service.head = self.inputs["expected_current_head"] = oid(12)
        self.inputs["historical_revisions"] = [oid(1)]
        result = self.run_pool()
        self.assertEqual(result.reason, "historical_pair_limit")
        self.assertEqual(result.requests["immutable_downloads"], 32)
        self.assertEqual(result.requests["historical_downloads"], 0)
        self.assertEqual(self.service.attempted_deletes, [])

        self.service.start()
        self.inputs["historical_revisions"] = [oid(3), oid(1), oid(2)]
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_completion", result.reason)
        self.assertEqual(result.historical_revisions, [oid(n) for n in range(1, 4)])
        self.assertEqual(result.requests["immutable_downloads"], 20)
        self.assertEqual(result.requests["historical_downloads"], 0)
        self.assertEqual([generation["version"] for generation in result.plan["batch"]], ["1-1"])
        self.assertEqual(len(result.deleted), 10)

    def test_maximum_paginated_batch_and_ambiguous_last_delete_fit_exact_budget(self):
        self.inputs["family"] = "syncthing"
        for n in range(2, 10):
            version = f"{n}-1"
            self.revision(n, version, parent=n - 1 if n > 2 else None,
                          entries=self.entries(version, optional=True))
        self.legacy(self.service.files[oid(9)])
        self.service.head = oid(9)
        self.inputs["historical_revisions"] = [oid(n) for n in range(2, 9)]
        for n in range(300 - len(self.service.assets)):
            self.service.add_asset(f"foreign-{n}", 1, None)
        self.service.lose_on_delete = 12
        result = self.run_pool()
        self.assertEqual(result.outcome, "verified_completion", result.reason)
        self.assertEqual(len(result.deleted), 12)
        self.assertEqual(result.capacity["free"], 12)
        self.assertEqual(MAINTENANCE_REST_LIMIT, 79)
        self.assertEqual(result.requests["rest_attempts"], 79)
        self.assertEqual(result.requests["maintenance_delete_attempts"], 12)
        self.assertEqual(result.requests["graphql_mutation_attempts"], 0)
        self.assertEqual(result.requests["immutable_downloads"], 32)
        self.assertTrue(all(len(item["rate_limit"]) == 5 for item in result.requests["attempts"]))


class TransportTests(unittest.TestCase):
    def test_exact_read_requires_armed_next_target(self):
        service = Service()
        service.api.admit_capacity()
        with self.assertRaises(BudgetError):
            service.api.get_maintenance_target(101)

        service.api.arm_maintenance((101, 102))
        for identity in (102, 999, True):
            with self.assertRaises(BudgetError):
                service.api.get_maintenance_target(identity)

        self.assertEqual(service.api.report()["rest_attempts"], 0)

    def test_exact_target_read_uses_one_request(self):
        service = Service()
        service.api.admit_capacity()
        record = service.add_asset("candidate", 10, "sha256:" + "a" * 64,
                                   identity=101)
        name, asset = parse_asset(record)
        expected = Inventory(1, {name: asset})
        service.api.arm_maintenance((101,))

        verify_target(service.api, MaintenanceResult(),
                      expected, asset_identity(name, asset))

        self.assertEqual(service.api.report()["rest_attempts"], 1)
        self.assertEqual(service.attempted_deletes, [])

    def test_changed_target_identity_blocks_before_delete(self):
        for effect in ("rename", "digest", "size", "label", "missing"):
            with self.subTest(effect=effect):
                service = Service()
                service.api.admit_capacity()
                record = service.add_asset("candidate", 10, "sha256:" + "a" * 64,
                                           identity=101)
                name, asset = parse_asset(record)
                expected = Inventory(1, {name: asset})
                service.api.arm_maintenance((101,))

                if effect == "rename":
                    record["name"] = "renamed"
                elif effect == "digest":
                    record["digest"] = "sha256:" + "b" * 64
                elif effect == "size":
                    record["size"] += 1
                elif effect == "label":
                    record["label"] = "changed"
                else:
                    del service.assets[name]

                result = MaintenanceResult()
                with self.assertRaises(CompetingInventory):
                    verify_target(service.api, result,
                                  expected, asset_identity(name, asset))

                self.assertEqual(result.conflicting[0]["expected"]["id"], 101)
                self.assertEqual(service.attempted_deletes, [])
                self.assertEqual(service.api.report()["rest_attempts"], 1)

    def test_maintenance_transport_refuses_upload_commit_staged_delete_and_unplanned_id(self):
        service = Service()
        service.api.admit_capacity()
        service.api.arm_maintenance((101, 102))
        for action in (
            lambda: service.api.upload_asset(10, "test", b"content"),
            lambda: service.api.commit_metadata("successor", expected_head=oid(1), message="message", additions=()),
            lambda: service.api.delete_staged_asset(101),
            lambda: service.api.delete_maintenance_asset(102),
            lambda: service.api.admission_get(admission.ARTIFACT_URL.split(f"{API}/", 1)[1]),
            lambda: service.api.get("repos/T4T3Z0R/packages/git/refs"),
        ):
            with self.assertRaises((BudgetError, ValueError)):
                action()
        self.assertEqual(service.api.report()["rest_attempts"], 0)


@unittest.skipUnless(all(shutil.which(tool) for tool in ("vercmp", "bsdtar", "gpg", "zstd")),
                     "requires native Arch vercmp with GnuPG")
class NativeMaintenanceTests(Scenario, fixtures.SigningFixture):
    def test_signed_native_maintenance_uses_real_gpg_and_version_ordering(self):
        self.fixture_sign = self.sign
        self.fixture_verify = self.verify
        self.revision(7, "2:2-1")
        self.revision(8, "2:3-1", parent=7)
        self.legacy(self.revision(9, "2:4-1", parent=8))
        self.service.head = oid(9)
        self.direct_package("1:99-10")
        result = maintain_pool(**self.prepare_dispatch())
        self.assertEqual(result.outcome, "verified_completion")
        self.assertEqual([item["version"] for item in result.plan["batch"]], ["1:99-10"])


if __name__ == "__main__":
    unittest.main()
