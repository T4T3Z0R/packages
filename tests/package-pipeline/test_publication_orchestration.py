import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import nullcontext, redirect_stderr
from dataclasses import replace
from io import StringIO
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, unquote, urlsplit

import test_publication_admission as admission
import test_publication_preparation as preparation
import test_validation_ledger as ledger
import verify_source_contract
from package_release_contract import CONTRACTS
from publication_orchestration import (
    attempt_commit, publication_receipt, publish, publish_prepared, restoration_receipt,
    restore_metadata, run_publisher,
)
from publication_admission import ApprovedSource
from pathlib import Path
from types import SimpleNamespace
from publication_preparation import PreparedPublication, metadata_bytes, signature_path
from publication_recovery import (
    RECOVERY_JOB_ID, RECOVERY_JOB_NAME, RECOVERY_WORKFLOW, recover_publication, run_operator_recovery,
)
from publication_result import PublicationResult
from publisher_candidate import Candidate, PreparationError, extract_candidates, filename, read_native
from publisher_github import (
    API, MAIN_REF, METADATA_PATHS, METADATA_REF, REST_FAILURE_RESERVE, REST_LIMIT,
    OPERATOR_REST_LIMIT, RELEASE_LOOKUP, REPO_PATH, GitHub, BudgetError,
)
from publisher_metadata import DATABASES, MetadataRevision, git_blob
from publisher_pool import Inventory, parse_asset
from publisher_public import CONVERGENCE_SECONDS, PublicDeliveryError, PublicMetadata

BASE = "1" * 40
SUCCESSOR = "2" * 40
RESTORED = "3" * 40
COMPETITOR = "4" * 40
RELEASE_ID = 377187874
TOKEN = admission.TOKEN


class Clock:
    now = 0

    def read(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def tree_for(files):
    tree = {path: ("blob", "100644", git_blob(data), len(data)) for path, data in files.items()}
    return tree | {"README.md": ("blob", "100644", "a" * 40, 87)}


class Service:
    def __init__(self, revision=admission.OID, *, operator=False):
        self.clock = Clock()
        self.api_opener = Mock(open=self.authenticated)
        self.public_opener = Mock(open=self.public_request)
        with patch.dict(os.environ, GITHUB_TOKEN=TOKEN):
            self.api = GitHub(opener=self.api_opener, operator=operator)
        self.public = PublicMetadata(opener=self.public_opener, monotonic=self.clock.read, sleep=self.clock.advance)
        self.revision = revision
        self.head = BASE
        self.files = {}
        self.commits = {}
        self.trees = {}
        self.assets = {}
        self.delivery = {}
        self.attempted_uploads = []
        self.attempted_commits = []
        self.attempted_deletes = []
        self.upload_effects = []
        self.commit_effects = []
        self.redirect_hosts = ["release-assets.githubusercontent.com"]
        self.stale_rounds = 0
        self.stale_revision = BASE
        self.branch_reads = 0
        self.old_public = None
        self.main_reads = 0
        self.main_moves_at = None
        self.head_moves_on_delete = False
        self.lose_deletion = False
        self.deletion_fails = False
        self.admission_routes = {}
        self.inventory_fails_after_upload = False
        self.quota_tightens_after_upload = False

    def add_revision(self, oid, files, parents=(), message="Seed metadata"):
        self.files[oid] = dict(files)
        tree_id = git_blob(oid.encode())
        self.commits[oid] = {"sha": oid, "tree": {"sha": tree_id}, "message": message,
                             "parents": [{"sha": parent} for parent in parents]}
        self.trees[tree_id] = {"sha": tree_id, "truncated": False, "tree": [
            {"path": path, "type": kind, "mode": mode, "sha": sha, "size": size}
            for path, (kind, mode, sha, size) in tree_for(files).items()
        ]}

    def add_asset(self, name, size, digest, *, label=None, identity=None, state="uploaded", data=None):
        identity = identity if identity is not None else len(self.assets) + 10000
        url = f"https://github.com/{admission.REPO}/releases/download/arch-repo/{name}"
        record = {"id": identity, "size": size, "digest": digest, "label": label, "state": state,
                  "name": name, "url": f"{API}/{REPO_PATH}/releases/assets/{identity}",
                  "browser_download_url": url}
        self.assets[name] = record
        if data is not None:
            self.delivery[name] = data
        return record

    def authenticated(self, request, timeout):
        url = request.full_url
        base = f"{API}/{REPO_PATH}"
        method = request.get_method()
        assert request.get_header("Authorization") == f"Bearer {TOKEN}"
        if url in self.admission_routes:
            return admission.response(url, self.admission_routes[url])
        if url == f"{API}/{MAIN_REF}":
            self.main_reads += 1
            revision = self.revision if self.main_reads != self.main_moves_at else COMPETITOR
            return admission.response(url, admission.main(revision))
        if url == f"{API}/{METADATA_REF}":
            return admission.response(url, {"ref": "refs/heads/repo-metadata",
                                            "object": {"sha": self.head, "type": "commit"}})
        if url.startswith(base + "/git/commits/"):
            return admission.response(url, self.commits[url.rsplit("/", 1)[-1]])
        if url.startswith(base + "/git/trees/"):
            return admission.response(url, self.trees[url.rsplit("/", 1)[-1].split("?")[0]])
        if url == f"{API}/{RELEASE_LOOKUP}":
            if self.inventory_fails_after_upload and self.attempted_uploads:
                raise TimeoutError()
            target = f"{base}/releases/{RELEASE_ID}"
            return admission.response(url, {"id": RELEASE_ID, "tag_name": "arch-repo", "draft": False,
                                            "url": target, "assets_url": target + "/assets"})
        if url.startswith(f"{base}/releases/{RELEASE_ID}/assets?"):
            page = int(parse_qs(urlsplit(url).query)["page"][0])
            records = list(self.assets.values())
            used = 950 if self.quota_tightens_after_upload and self.attempted_uploads else 7
            fields = admission.headers(used=used)
            if len(records) > page * 100:
                fields["Link"] = f'<{url.rsplit("=", 1)[0]}={page + 1}>; rel="next"'
            return admission.response(url, records[(page - 1) * 100:page * 100], fields=fields)
        if url.startswith("https://uploads.github.com/"):
            assert method == "POST" and urlsplit(url).path == f"/{REPO_PATH}/releases/{RELEASE_ID}/assets"
            return self.upload(request)
        if method == "DELETE" and url.startswith(base + "/releases/assets/"):
            identity = int(url.rsplit("/", 1)[-1])
            self.attempted_deletes.append(identity)
            if self.deletion_fails:
                return admission.response(url, status=503)
            name, = [name for name, record in self.assets.items() if record["id"] == identity]
            del self.assets[name]
            if self.head_moves_on_delete:
                self.head = COMPETITOR
            if self.lose_deletion:
                raise TimeoutError()
            return admission.response(url, status=204)
        if url == API + "/graphql":
            return self.mutate(request)
        raise AssertionError(f"Unexpected authenticated request {method} {url}")

    def upload(self, request):
        params = parse_qs(urlsplit(request.full_url).query)
        name, label = (params[key][0] for key in ("name", "label"))
        assert request.get_header("Content-length") is not None
        data = request.data.read()
        assert int(request.get_header("Content-length")) == len(data)
        self.attempted_uploads.append(name)
        effect = self.upload_effects.pop(0) if self.upload_effects else "ok"
        if name in self.assets or effect == "collision":
            if name not in self.assets:
                self.add_asset(name, 1, "sha256:" + "f" * 64, label="someone-else")
            return admission.response(request.full_url, status=422)
        if effect == "absent":
            raise TimeoutError()
        if effect in {"starter", "owned_starter"}:
            self.add_asset(name, 0, None, state="starter", label=label if effect == "owned_starter" else None)
            return admission.response(request.full_url, status=502)
        record = self.add_asset(name, len(data), "sha256:" + preparation.sha(data),
                                label="someone-else" if effect == "foreign" else label,
                                data=data[::-1] if effect == "mismatch" else data)
        if effect == "interrupted":
            raise SystemExit("simulated runner loss after acceptance")
        if effect in {"lost", "foreign"}:
            raise TimeoutError()
        if effect == "malformed":
            return admission.response(request.full_url, status=201, body=b"{")
        return admission.response(request.full_url, record, status=201)

    def mutate(self, request):
        variables = json.loads(request.data)["variables"]["input"]
        assert variables["expectedHeadOid"] == self.head
        assert variables["branch"] == {"repositoryNameWithOwner": admission.REPO, "branchName": "repo-metadata"}
        changes = variables["fileChanges"]
        assert changes.keys() == {"additions"}
        files = {entry["path"]: base64.b64decode(entry["contents"], validate=True) for entry in changes["additions"]}
        assert files.keys() == METADATA_PATHS.keys()
        self.attempted_commits.append((self.head, files))
        effect = self.commit_effects.pop(0) if self.commit_effects else "ok"
        fields = admission.headers("graphql")
        if effect == "rejected":
            return admission.response(request.full_url, {"errors": [{"type": "STALE_DATA"}]}, fields=fields)
        if effect == "lost_unchanged":
            raise TimeoutError()
        oid = SUCCESSOR if self.head == BASE else RESTORED
        parent = self.head
        message = variables["message"]["headline"]
        if "body" in variables["message"]:
            message += "\n\n" + variables["message"]["body"]
        if effect == "competitor":
            oid, message = COMPETITOR, "Competing commit"
        if effect in {"invalid", "invalid_lost"}:
            files = files | {"x86_64/t4t3z0r.files.sig": b"invalid signed bytes"}
        self.add_revision(oid, files, (parent,), message)
        self.head = oid
        if effect in {"lost", "invalid_lost", "competitor"}:
            raise TimeoutError()
        return admission.response(request.full_url, {"data": {"createCommitOnBranch": {"commit": {"oid": oid}}}},
                                  fields=fields)

    def public_request(self, request, timeout):
        assert not any(request.get_header(name) for name in ("Authorization", "Cookie", "Proxy-authorization"))
        target = urlsplit(request.full_url)
        if target.netloc == "raw.githubusercontent.com":
            _owner, _repository, ref, path = target.path.strip("/").split("/", 3)
            if ref == "repo-metadata":
                ref = self.head
                if self.head != BASE:
                    if self.branch_reads < 4 * self.stale_rounds:
                        ref = self.stale_revision
                    self.branch_reads += 1
                elif self.old_public is not None:
                    ref = self.old_public
            return admission.response(request.full_url, body=self.files[ref][path], fields={})
        name = unquote(target.path.rsplit("/", 1)[-1])
        if target.netloc == "github.com" and self.redirect_hosts:
            return admission.response(request.full_url, status=302,
                                      fields={"Location": f"https://{self.redirect_hosts[0]}/asset/{name}?ticket=example"})
        if target.netloc in self.redirect_hosts[:-1]:
            upcoming = self.redirect_hosts[self.redirect_hosts.index(target.netloc) + 1]
            return admission.response(request.full_url, status=302,
                                      fields={"Location": f"https://{upcoming}/asset/{name}?ticket=example"})
        return admission.response(request.full_url, body=self.delivery[name], fields={})


@unittest.skipUnless(shutil.which("bsdtar") and shutil.which("zstd"), "requires bsdtar and zstd fixtures")
class OrchestrationTests(preparation.ScratchTests):
    def setUp(self):
        super().setUp()
        self.service = Service()
        self.seed = self.root / "seed"
        self.seed.mkdir()
        self.previous = {"yazi": preparation.entry("yazi")}
        self.write_signed_fixture(self.seed, self.previous)
        self.predecessor_files = metadata_bytes(self.seed)
        self.service.add_revision(BASE, self.predecessor_files)
        for name, asset in preparation.assets_for(*self.previous.values()).items():
            self.service.add_asset(name, asset.size, asset.digest, identity=asset.id)
        self.seed_inventory = Inventory(RELEASE_ID, dict(map(parse_asset, self.service.assets.values())))

    def write_signed_fixture(self, path, entries):
        preparation.metadata_archives(path, entries)
        for name in DATABASES:
            signature_path(path / name).write_bytes(b"test:" + git_blob((path / name).read_bytes()).encode())

    def verify(self, payload, signature):
        self.assertEqual(signature.read_bytes(), b"test:" + git_blob(payload.read_bytes()).encode())

    def prepared(self, family="broot"):
        names = CONTRACTS[family].required + CONTRACTS[family].optional if family == "syncthing" else (family,)
        packages = {filename(name, "2-1", "x86_64"): preparation.package_bytes(name, "2-1", "x86_64")[0]
                    for name in names}
        archive = preparation.zipped(self.root / "candidate.zip", packages)
        approved = preparation.approved(archive, family=family)
        candidates = extract_candidates(approved, archive, self.root / "candidates")
        entries = dict(self.previous)
        for name, candidate in candidates.items():
            sig = b"package-signature:" + candidate.sha256.encode()
            signature_path(candidate.path).write_bytes(sig)
            entries[name] = preparation.entry(name, "2-1", payload=candidate.path.read_bytes(), sig=sig)
        successor = self.root / "successor"
        successor.mkdir()
        self.write_signed_fixture(successor, entries)
        base = MetadataRevision(BASE, (), "Seed metadata", tree_for(self.predecessor_files))
        return PreparedPublication(approved, self.seed_inventory, candidates, base,
                                   self.predecessor_files, metadata_bytes(successor), self.previous, entries)

    def publish(self, family="broot", *, charge_preparation=0, output=None):
        context = self.prepared(family)
        self.service.api.admit_capacity()
        for _ in range(charge_preparation):
            self.service.api.get(RELEASE_LOOKUP)
        with patch("publication_orchestration.prepare_publication", return_value=nullcontext(context)):
            if output is not None:
                return run_publisher(api=self.service.api, public=self.service.public, output=output)
            return publish(self.service.api, self.service.public)

    def test_successful_publication_with_cache_convergence(self):
        self.service.stale_rounds = 2
        self.service.redirect_hosts = ["objects.githubusercontent.com", "release-assets.githubusercontent.com"]
        output = StringIO()
        self.assertEqual(self.publish(output=output), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["outcome"], "published")
        self.assertTrue(result["publication_verified"])
        self.assertEqual(self.service.head, result["successor"])
        self.assertEqual(result["public_head"], result["successor"])
        self.assertEqual(result["package"], "broot")
        self.assertEqual(result["packages"], {"broot": "2-1"})
        self.assertEqual(result["approved_revision"], self.service.revision)
        self.assertEqual(self.service.clock.now, 30)
        self.assertEqual(len(result["confirmed_assets"]), 2)
        self.assertEqual(len(result["public_verified_assets"]), 2)
        self.assertEqual(result["requests"]["public_redirects"], 4)
        self.assertEqual(result["requests"]["graphql_mutation_attempts"], 1)
        self.assertFalse(self.service.attempted_deletes)

    def test_unconfirmed_authoritative_predecessor_stops_before_local_signing(self):
        archive = preparation.zipped(self.root / "new.zip", {
            preparation.PKG: preparation.package_bytes("broot", "2-1", "x86_64")[0],
        })
        approved = preparation.approved(archive)
        self.service.old_public = COMPETITOR
        self.service.add_revision(COMPETITOR, dict.fromkeys(METADATA_PATHS, b"stale"))
        self.service.api.admit_capacity()

        def admit(_api, *, snapshot, **kwargs):
            shutil.copyfile(archive, snapshot)
            return approved

        with patch("publication_preparation.admit_publication", side_effect=admit), patch(
            "publication_preparation.verification_keyring", return_value=self.verify,
        ):
            sign = Mock()
            result = publish(self.service.api, self.service.public, root=self.root, package="broot",
                             selected_source=approved.selected_source, artifact_id=approved.artifact_id,
                             inputs={}, archive=archive, sign=sign)
        self.assertEqual((result.outcome, result.reason), ("preparation_failed", "predecessor_public_unconfirmed"))
        sign.assert_not_called()
        self.assertFalse(self.service.attempted_uploads or self.service.attempted_commits)

    def test_missing_committed_verification_key_stops_before_signing_or_mutation(self):
        archive = preparation.zipped(self.root / "new.zip", {
            preparation.PKG: preparation.package_bytes("broot", "2-1", "x86_64")[0],
        })
        approved = preparation.approved(archive)
        self.service.api.admit_capacity()

        def admit(_api, *, snapshot, **kwargs):
            shutil.copyfile(archive, snapshot)
            return approved

        sign = Mock()
        with (patch("publication_preparation.admit_publication", side_effect=admit),
              patch("publication_preparation.git", side_effect=subprocess.CalledProcessError(128, "git show")) as git):
            result = publish(self.service.api, self.service.public, root=self.root, package="broot",
                             selected_source=approved.selected_source, artifact_id=approved.artifact_id,
                             inputs={}, archive=archive, sign=sign)
        git.assert_called_once_with(self.root, "show", f"{approved.revision}:arch/keys/t4t3z0r-package-signing.asc")
        self.assertEqual((result.outcome, result.reason), ("preparation_failed", "predecessor_verification_failed"))
        sign.assert_not_called()
        self.assertFalse(self.service.attempted_uploads or self.service.attempted_commits or self.service.attempted_deletes)

    def test_preexisting_collision_refuses_upload(self):
        self.service.add_asset(preparation.PKG, 1, "sha256:" + "e" * 64)
        result = self.publish()
        self.assertEqual(result.reason, "filename_collision")
        self.assertFalse(self.service.attempted_uploads or self.service.attempted_deletes)

    def test_partial_upload_collision_preserves_foreign_asset_and_cleans_exact_id(self):
        self.service.upload_effects = ["ok", "collision"]
        self.service.lose_deletion = True
        result = self.publish()
        self.assertEqual((result.reason, result.cleanup), ("filename_collision", "verified"))
        self.assertIn(preparation.PKG + ".sig", self.service.assets)
        self.assertEqual(result.cleanup_removed, [result.confirmed_assets[preparation.PKG]])
        self.assertEqual(set(self.seed_inventory.assets) - self.service.assets.keys(), set())
        self.assertEqual(len(self.service.attempted_uploads), 2)

    def test_lost_upload_is_publicly_verified_and_forward_can_resume(self):
        self.service.upload_effects = ["lost", "ok"]
        result = self.publish()
        self.assertEqual(result.outcome, "published")
        self.assertEqual(result.requests["upload_reconciliation_rest_attempts"], 2)
        self.assertEqual(self.service.attempted_uploads, [preparation.PKG, preparation.PKG + ".sig"])

    def test_malformed_upload_receipt_uses_inventory_instead_of_retrying(self):
        self.service.upload_effects = ["malformed", "ok"]
        result = self.publish()
        self.assertEqual(result.outcome, "published")
        self.assertEqual(len(self.service.attempted_uploads), 2)
        self.assertEqual(result.requests["upload_reconciliation_rest_attempts"], 2)

    def test_invalid_upload_quota_does_not_block_publication_or_reconciliation(self):
        for effect, header in (("ok", None), ("malformed", "invalid")):
            with self.subTest(effect=effect, header=header):
                self.setUp()
                self.service.upload_effects = [effect]

                def reply(request, timeout):
                    handle = self.service.authenticated(request, timeout)
                    if request.full_url.startswith("https://uploads.github.com/"):
                        admission.set_quota_header(handle, "Remaining", header)
                    return handle

                self.service.api_opener.open = reply
                result = self.publish()
                self.assertEqual(result.outcome, "published")
                self.assertEqual(len(self.service.attempted_uploads), 2)
                self.assertFalse(self.service.attempted_deletes)
                self.assertEqual(result.requests["upload_attempts"], 2)
                self.assertEqual(result.requests["upload_reconciliation_rest_attempts"],
                                 0 if effect == "ok" else 2)
                self.assertEqual(len(result.confirmed_assets), 2)
                uploads = [a for a in result.requests["attempts"] if a["operation"] == "upload"]
                self.assertEqual(uploads[0]["rate_limit"]["Remaining"],
                                 "missing" if header is None else "malformed")

    def test_ambiguous_upload_reconciles_despite_lower_reported_quota(self):
        self.service.upload_effects = ["lost", "ok"]
        self.service.quota_tightens_after_upload = True
        result = self.publish()
        self.assertEqual(result.outcome, "published")
        self.assertEqual(len(self.service.attempted_uploads), 2)
        self.assertEqual(len(self.service.attempted_commits), 1)
        self.assertEqual(result.cleanup, "not_needed")

    def test_actual_rate_limit_stops_forward_publication_without_upload_retry(self):
        for recovery_available in (True, False):
            with self.subTest(recovery_available=recovery_available):
                self.setUp()
                rejected = []

                def reply(request, timeout):
                    if (request.full_url.startswith("https://uploads.github.com/")
                            and self.service.attempted_uploads):
                        rejected.append(request.full_url)
                        return admission.response(request.full_url, status=429,
                                                  fields=admission.headers(used=5000))
                    if rejected and not recovery_available:
                        return admission.response(request.full_url, status=429,
                                                  fields=admission.headers(used=5000))
                    return self.service.authenticated(request, timeout)

                self.service.api_opener.open = reply
                result = self.publish()
                self.assertEqual(len(rejected), 1)
                self.assertEqual(result.requests["upload_attempts"], 2)
                self.assertEqual(self.service.head, BASE)
                self.assertFalse(self.service.attempted_commits)
                if recovery_available:
                    self.assertEqual(result.outcome, "staging_failed_predecessor_preserved")
                    self.assertEqual(result.cleanup, "verified")
                    self.assertNotIn(preparation.PKG, self.service.assets)
                else:
                    self.assertEqual(result.outcome, "unresolved")
                    self.assertEqual(result.cleanup, "preserved")
                    self.assertTrue(result.owner_attention)
                    self.assertIn(preparation.PKG, self.service.assets)
                    self.assertFalse(self.service.attempted_deletes)

    def test_unresolved_upload_preserves_all_assets(self):
        self.service.upload_effects = ["ok", "foreign"]
        result = self.publish()
        self.assertEqual((result.reason, result.cleanup), ("upload_unresolved", "preserved"))
        self.assertTrue(result.owner_attention)
        self.assertEqual(self.service.head, BASE)
        self.assertFalse(self.service.attempted_deletes or self.service.attempted_commits)

    def test_reconciliation_read_failure_preserves_ambiguous_assets(self):
        self.service.upload_effects = ["lost"]
        self.service.inventory_fails_after_upload = True
        result = self.publish()
        self.assertEqual((result.reason, result.cleanup), ("upload_unresolved", "preserved"))
        self.assertIn(preparation.PKG, self.service.assets)

    def test_write_specific_label_allows_owned_starter_cleanup(self):
        self.service.upload_effects = ["ok", "owned_starter"]
        result = self.publish()
        self.assertEqual((result.reason, result.cleanup), ("upload_incomplete_starter", "verified"))
        self.assertEqual(len(self.service.attempted_deletes), 2)
        self.assertEqual(self.service.head, BASE)

    def test_incomplete_starter_is_visible_and_preserved(self):
        self.service.upload_effects = ["ok", "starter"]
        result = self.publish()
        self.assertEqual((result.reason, result.cleanup), ("upload_incomplete_starter", "preserved"))
        self.assertEqual(self.service.assets[preparation.PKG + ".sig"]["state"], "starter")
        self.assertFalse(self.service.attempted_deletes)

    def test_confirmed_absence_cleans_known_partial_pair(self):
        self.service.upload_effects = ["ok", "absent"]
        result = self.publish()
        self.assertEqual((result.reason, result.cleanup), ("upload_absent", "verified"))
        self.assertEqual(len(self.service.attempted_deletes), 1)

    def test_public_bytes_mismatch_and_separate_cleanup_failure(self):
        self.service.upload_effects = ["mismatch"]
        self.service.deletion_fails = True
        output = StringIO()
        self.assertEqual(self.publish(output=output), 1)
        result = json.loads(output.getvalue())
        self.assertEqual((result["reason"], result["cleanup"]), ("asset_delivery_mismatch", "failed"))
        self.assertEqual(result["cleanup_unverified"], list(result["confirmed_assets"].values()))
        self.assertTrue(result["owner_attention"])
        self.assertIn("Cleanup failed", result["notification"]["message"])
        self.assertFalse(result["public_verified_assets"] or self.service.attempted_commits)

    def test_cleanup_requires_a_fresh_head_observation_even_if_predecessor_was_seen(self):
        self.service.upload_effects = ["mismatch"]
        original_get = self.service.api.get

        def fail_terminal_head(endpoint, *, recovery=False):
            if recovery and endpoint == METADATA_REF:
                raise BudgetError("Unavailable")
            return original_get(endpoint, recovery=recovery)

        with patch.object(self.service.api, "get", side_effect=fail_terminal_head):
            result = self.publish()
        self.assertEqual(result.observed_head, BASE)
        self.assertEqual((result.outcome, result.cleanup), ("unresolved", "failed"))
        self.assertFalse(self.service.attempted_deletes)

    def test_stale_main_at_commit_boundary_cleans_staging(self):
        self.service.main_moves_at = 2
        result = self.publish()
        self.assertEqual((result.outcome, result.cleanup), ("staging_failed_predecessor_preserved", "verified"))
        self.assertEqual(len(self.service.attempted_deletes), 2)
        self.assertFalse(self.service.attempted_commits)

    def test_unexpected_head_refuses_any_mutation(self):
        self.service.add_revision(COMPETITOR, self.predecessor_files)
        self.service.head = COMPETITOR
        result = self.publish()
        self.assertEqual((result.outcome, result.observed_head), ("unexpected_competing_state", COMPETITOR))
        self.assertFalse(self.service.attempted_uploads or self.service.attempted_commits or self.service.attempted_deletes)

    def test_conditional_rejection_and_head_change_during_cleanup(self):
        self.service.commit_effects = ["rejected"]
        self.service.head_moves_on_delete = True
        result = self.publish()
        self.assertEqual((result.outcome, result.cleanup), ("unexpected_competing_state", "stopped"))
        self.assertEqual(result.observed_head, COMPETITOR)
        self.assertEqual(len(self.service.attempted_commits), 1)
        self.assertEqual(len(self.service.attempted_deletes), 1)

    def test_lost_successful_commit_response(self):
        self.service.commit_effects = ["lost"]
        result = self.publish()
        self.assertTrue(result.publication_verified)
        self.assertEqual(result.successor, SUCCESSOR)
        self.assertEqual(len(self.service.attempted_commits), 1)

    def test_lost_response_with_old_head_preserves_assets_for_late_commit(self):
        self.service.commit_effects = ["lost_unchanged"]
        result = self.publish()
        self.assertEqual((result.outcome, result.cleanup), ("unresolved", "preserved"))
        self.assertFalse(self.service.attempted_deletes)

    def test_competing_commit_never_restored_or_cleaned(self):
        self.service.commit_effects = ["competitor"]
        result = self.publish()
        self.assertEqual((result.outcome, result.observed_head), ("unexpected_competing_state", COMPETITOR))
        self.assertEqual(len(self.service.attempted_commits), 1)
        self.assertFalse(self.service.attempted_deletes)

    def test_cdn_deadline_is_committed_unconfirmed_and_never_restores(self):
        self.service.stale_rounds = 100
        output = StringIO()
        self.assertEqual(self.publish(output=output), 1)
        result = json.loads(output.getvalue())
        self.assertEqual(result["outcome"], "committed_but_unconfirmed")
        self.assertFalse(result["publication_verified"] or result["public_converged"])
        self.assertEqual(result["public_head"], SUCCESSOR)
        self.assertEqual(self.service.clock.now, CONVERGENCE_SECONDS)
        self.assertEqual(self.service.branch_reads, 160)
        self.assertEqual(len(self.service.attempted_commits), 1)
        self.assertFalse(self.service.attempted_deletes)

    def test_invalid_successor_and_lost_restoration_response_restore_exact_bytes(self):
        self.service.commit_effects = ["invalid_lost", "lost"]
        output = StringIO()
        self.assertEqual(self.publish(output=output), 1)
        result = json.loads(output.getvalue())
        self.assertEqual((result["outcome"], result["successor"], result["restored"]),
                         ("predecessor_restored", SUCCESSOR, RESTORED))
        self.assertFalse(result["publication_verified"] or result["owner_attention"])
        self.assertTrue(result["restoration_verified"])
        self.assertEqual(result["public_head"], RESTORED)
        self.assertIn("publication failed", result["notification"]["message"])
        self.assertIn("Recovery verified", result["notification"]["message"])
        self.assertEqual(self.service.attempted_commits[1], (SUCCESSOR, self.predecessor_files))
        self.assertEqual(self.service.files[RESTORED], self.predecessor_files)
        self.assertEqual(json.loads(self.service.commits[RESTORED]["message"].split("\n\n", 1)[1]), {
            "schema": "packages-restoration-v1", "source": BASE,
            "metadata": {path: preparation.sha(data) for path, data in self.predecessor_files.items()},
        })
        self.assertEqual(result["cleanup"], "verified")
        self.assertEqual(len(self.service.attempted_deletes), 2)

    def test_verified_restoration_remains_reported_if_cleanup_stops(self):
        self.service.commit_effects = ["invalid", "ok"]
        self.service.head_moves_on_delete = True
        result = self.publish()
        self.assertEqual((result.outcome, result.observed_head), ("unexpected_competing_state", COMPETITOR))
        self.assertTrue(result.restoration_verified and result.owner_attention)
        self.assertFalse(result.publication_verified)
        self.assertEqual(result.cleanup, "stopped")
        self.assertEqual(len(self.service.attempted_deletes), 1)

    def test_restoration_failure_preserves_assets_and_notifies_owner(self):
        self.service.commit_effects = ["invalid", "rejected"]
        result = self.publish()
        self.assertEqual((result.outcome, result.cleanup), ("restoration_failed", "preserved"))
        self.assertTrue(result.owner_attention)
        self.assertFalse(self.service.attempted_deletes)
        self.assertEqual(len(self.service.attempted_commits), 2)

    def test_restoration_public_unconfirmed_keeps_staging_assets(self):
        self.service.commit_effects = ["invalid", "ok"]
        self.service.stale_revision, self.service.stale_rounds = SUCCESSOR, 100
        result = self.publish()
        self.assertEqual((result.outcome, result.cleanup), ("restoration_unconfirmed", "preserved"))
        self.assertEqual(result.restored, RESTORED)
        self.assertTrue(result.owner_attention)
        self.assertFalse(self.service.attempted_deletes)

    def test_worst_case_restoration_and_cleanup_fit_reserve(self):
        for number in range(286):
            self.service.add_asset(f"old-{number}", 1, "sha256:" + "c" * 64)
        self.service.upload_effects = ["lost"] * 3
        self.service.commit_effects = ["invalid", "lost"]
        result = self.publish("syncthing", charge_preparation=12)
        self.assertEqual(result.outcome, "predecessor_restored")
        self.assertEqual(result.requests["recovery_rest_attempts"], REST_FAILURE_RESERVE)
        self.assertEqual(result.requests["rest_attempts"], REST_LIMIT - 3)
        self.assertEqual(result.requests["upload_attempts"], 12)
        self.assertEqual(result.requests["cleanup_delete_attempts"], 12)
        self.assertEqual(result.requests["upload_reconciliation_rest_attempts"], 12)
        self.assertEqual(result.requests["graphql_mutation_attempts"], 2)


class UploadIntentTests(unittest.TestCase):
    """Exercise real orchestration and HTTP request construction without Arch tools."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.service = Service()
        path = Path(directory.name) / preparation.PKG
        payload, sig = b"prepared package", b"prepared signature"
        path.write_bytes(payload)
        signature_path(path).write_bytes(sig)
        candidate = Candidate("broot", "2-1", "x86_64", path, preparation.sha(payload), len(payload))
        entry = preparation.entry("broot", "2-1", payload=payload, sig=sig)
        old = dict.fromkeys(METADATA_PATHS, b"old metadata")
        new = dict.fromkeys(METADATA_PATHS, b"new metadata")
        self.service.add_revision(BASE, old)
        self.service.add_asset("unrelated", 3, "sha256:" + "f" * 64, identity=999)
        inventory = Inventory(RELEASE_ID, dict(map(parse_asset, self.service.assets.values())))
        approved = ApprovedSource("broot", self.service.revision, self.service.revision,
                                  7, 2, 9, "sha256:" + "b" * 64, 100, "2-1")
        self.prepared = PreparedPublication(approved, inventory, {"broot": candidate},
            MetadataRevision(BASE, (), "Seed metadata", tree_for(old)), old, new, {}, {"broot": entry})
        self.log = StringIO()

    def intents(self):
        return [json.loads(line.split("=", 1)[1]) for line in self.log.getvalue().splitlines()
                if line.startswith("publication_upload_intent=")]

    def publish(self, attempt=2, *, stream=None):
        # A fresh runner has no prior in-memory mutation or request-budget state.
        with patch.dict(os.environ, GITHUB_TOKEN=TOKEN):
            api = GitHub(opener=self.service.api_opener)
        api.admit_capacity()
        public = PublicMetadata(opener=self.service.public_opener, monotonic=self.service.clock.read,
                                sleep=self.service.clock.advance)
        result = PublicationResult()
        prepared = replace(self.prepared, approved=replace(self.prepared.approved, run_attempt=attempt))
        with redirect_stderr(self.log if stream is None else stream):
            publish_prepared(api, public, prepared, result)
        return result

    def test_intent_is_visible_before_each_post_and_binds_exact_bytes(self):
        original = self.service.upload
        def inspect(request):
            params = parse_qs(urlsplit(request.full_url).query)
            intent = self.intents()[-1]
            self.assertEqual(intent["label"], params["label"][0])
            self.assertEqual(intent["name"], params["name"][0])
            self.assertEqual(intent["occupied_asset_ids"], sorted(a["id"] for a in self.service.assets.values()))
            self.assertEqual(intent["expected_head"], BASE)
            self.assertEqual(intent["release_id"], RELEASE_ID)
            self.assertEqual(intent["artifact_id"], 9)
            self.assertEqual(intent["artifact_digest"], "sha256:" + "b" * 64)
            self.assertEqual(intent["infrastructure_revision"], self.service.revision)
            self.assertEqual((intent["run_id"], intent["run_attempt"]), (7, 2))
            self.assertEqual(intent["schema"], "packages-upload-intent-v1")
            self.assertRegex(intent["label"], r"^packages-r02-7-2-[0-9a-f]{32}$")
            return original(request)
        self.service.upload = inspect
        result = self.publish()
        self.assertEqual(result.outcome, "published")
        self.assertEqual(len(self.intents()), 2)
        self.assertEqual(len({i["label"] for i in self.intents()}), 2)
        for intent in self.intents():
            asset = self.service.assets[intent["name"]]
            self.assertEqual(asset["digest"], "sha256:" + intent["sha256"])
            self.assertEqual(asset["size"], intent["size"])
            self.assertNotIn(asset["id"], intent["occupied_asset_ids"])
        self.assertNotIn(TOKEN, self.log.getvalue())
        self.assertFalse(self.service.attempted_deletes)

    def test_interrupted_acceptance_blocks_retry_until_separate_cleanup(self):
        self.service.upload_effects = ["interrupted"]
        with self.assertRaises(SystemExit):
            self.publish()
        intent, = self.intents()
        asset = self.service.assets[preparation.PKG]
        self.assertEqual(asset["label"], intent["label"])
        self.assertEqual(asset["digest"], "sha256:" + intent["sha256"])
        self.assertEqual(asset["size"], intent["size"])
        self.assertNotIn(asset["id"], intent["occupied_asset_ids"])
        self.assertEqual(self.service.head, BASE)
        self.assertEqual(self.publish(attempt=3).reason, "filename_collision")
        self.assertEqual(len(self.intents()), 1)
        self.assertEqual(len(self.service.attempted_uploads), 1)
        self.assertFalse(self.service.attempted_deletes or self.service.attempted_commits)
        # Model separate owner-authorized cleanup under a writer hold. No new
        # production removal API is introduced, and the other asset survives.
        del self.service.assets[preparation.PKG]
        result = self.publish(attempt=4)
        self.assertEqual(result.outcome, "published")
        self.assertTrue(all(i["run_attempt"] == 4 for i in self.intents()[1:]))
        self.assertIn("unrelated", self.service.assets)

    def test_lost_response_and_foreign_same_name_are_not_confused(self):
        self.service.upload_effects = ["lost", "foreign"]
        result = self.publish()
        self.assertEqual((result.reason, result.cleanup), ("upload_unresolved", "preserved"))
        first, second = self.intents()
        self.assertEqual(self.service.assets[first["name"]]["label"], first["label"])
        foreign = self.service.assets[second["name"]]
        self.assertEqual(foreign["digest"], "sha256:" + second["sha256"])
        self.assertNotEqual(foreign["label"], second["label"])
        self.assertEqual(self.service.head, BASE)
        self.assertFalse(self.service.attempted_deletes or self.service.attempted_commits)

    def test_evidence_flush_failure_stops_before_upload(self):
        class BrokenLog(StringIO):
            def flush(self):
                raise OSError("simulated log failure")
        result = self.publish(stream=BrokenLog())
        self.assertEqual((result.reason, result.cleanup), ("upload_evidence_unavailable", "preserved"))
        self.assertTrue(result.owner_attention)
        self.assertFalse(self.service.attempted_uploads or self.service.attempted_deletes
                         or self.service.attempted_commits)

    def test_transport_rejects_unbound_or_malformed_labels_before_request(self):
        self.service.api.admit_capacity()
        for label in ("packages-r02-" + "f" * 32, "packages-r02-0-2-" + "f" * 32,
                      "packages-r02-7-02-" + "f" * 32, "packages-r02-7-2-" + "f" * 31):
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.service.api.upload_asset(RELEASE_ID, preparation.PKG, b"bytes", label=label)
        self.assertFalse(self.service.attempted_uploads)


class ExecutionTests(unittest.TestCase):
    def test_restoration_receipt_requires_exact_admitted_source(self):
        files = dict.fromkeys(METADATA_PATHS, b"old")
        source = MetadataRevision(BASE, (), "Seed metadata", tree_for(files))
        base = MetadataRevision(SUCCESSOR, (BASE,), "Superseded", tree_for(files))
        expected = {"schema": "packages-restoration-v1", "source": BASE,
                    "metadata": {path: preparation.sha(data) for path, data in files.items()}}
        self.assertEqual(json.loads(restoration_receipt(source, files)), expected)
        for candidate, payload, predecessor in (
            (source, files | {next(iter(files)): b"changed"}, BASE),
            (source, files, COMPETITOR), (base, files, SUCCESSOR),
        ):
            with self.subTest(candidate=candidate.oid, predecessor=predecessor):
                result = PublicationResult(predecessor=predecessor)
                api, public = Mock(), Mock()
                self.assertFalse(restore_metadata(api, public, result, base, candidate, payload))
                self.assertEqual(result.reason, "restoration_source_unverified")
                self.assertTrue(result.owner_attention)
                self.assertFalse(api.mock_calls or public.mock_calls)

    def test_publication_receipt_and_readback_survive_lost_response(self):
        approved = ApprovedSource("noctalia-greeter-t4t3z0r", "a" * 40, "v1.7.3",
                                  7, 2, 9, "sha256:" + "b" * 64, 100, "1.7.3-1",
                                  source_tag_object="c" * 40, source_commit="d" * 40)
        names = ["greeter-1.7.3-1-x86_64.pkg.tar.zst", "greeter-debug-1.7.3-1-x86_64.pkg.tar.zst"]
        candidates = {name: Candidate(name, "1.7.3-1", "x86_64", Path(name), char * 64, 10)
                      for name, char in zip(names, "ef", strict=True)}
        body = publication_receipt(SimpleNamespace(approved=approved, candidates=candidates))
        self.assertEqual(json.loads(body), {
            "schema": "packages-publication-v1", "package": approved.package,
            "infrastructure_revision": approved.revision, "selected_source": approved.selected_source,
            "source_tag_object": approved.source_tag_object, "source_commit": approved.source_commit,
            "run_id": 7, "run_attempt": 2, "artifact_id": 9, "artifact_digest": approved.artifact_digest,
            "packages": {name: char * 64 for name, char in zip(names, "ef", strict=True)},
        })
        for effect in ("ok", "lost"):
            service = Service()
            files = dict.fromkeys(METADATA_PATHS, b"old")
            successor = dict.fromkeys(METADATA_PATHS, b"new")
            service.add_revision(BASE, files)
            base = MetadataRevision(BASE, (), "Seed metadata", tree_for(files))
            service.api.admit_capacity()
            service.commit_effects = [effect]
            state, observed, revision = attempt_commit(service.api, "successor", base, successor, provenance=body)
            self.assertEqual((state, observed), ("verified", SUCCESSOR))
            self.assertEqual(revision.message.split("\n\n", 1)[1], body)
            self.assertEqual(len(service.attempted_commits), 1)
            self.assertEqual(service.api.report()["graphql_mutation_attempts"], 1)

    def test_each_candidate_outcome_is_reportable_and_only_verified_publishes(self):
        for outcome in (
            "published", "preparation_failed", "staging_failed_predecessor_preserved",
            "commit_rejected_predecessor_preserved", "unresolved", "committed_but_unconfirmed",
            "predecessor_restored", "restoration_unconfirmed", "restoration_failed",
            "unexpected_competing_state",
        ):
            with self.subTest(outcome=outcome):
                result = PublicationResult(outcome=outcome, owner_attention=False)
                output = StringIO()
                with patch("publication_orchestration.publish", return_value=result):
                    code = run_publisher(output=output)
                verified = outcome == "published"
                self.assertEqual(code, 0 if verified else 1)
                self.assertTrue(json.loads(output.getvalue())["notification"]["message"])

                run, jobs, _ = ledger.evidence()
                run["conclusion"] = jobs[1]["conclusion"] = "success" if code == 0 else "failure"
                jobs[2]["conclusion"] = "success"
                self.assertEqual(ledger.classify(
                    run, jobs, [], package="wezterm", target=ledger.FP,
                    fingerprint=lambda _sha, _package: ledger.FP,
                ), "published" if verified else "manual_review")

    def test_missing_token_still_reports_sanitized_result(self):
        output = StringIO()
        with patch.dict(os.environ, GITHUB_TOKEN="invalid token"):
            self.assertEqual(run_publisher(
                output=output, package="::error::private\nvalue",
                environ={"GITHUB_RUN_ID": str(admission.RUN_ID), "GITHUB_RUN_ATTEMPT": "1"},
            ), 1)
        result = json.loads(output.getvalue())
        self.assertEqual(result["reason"], "publisher_token_unavailable")
        self.assertEqual(result["run_id"], admission.RUN_ID)
        self.assertEqual(result["run_attempt"], 1)
        self.assertIsNone(result["package"])
        self.assertFalse(result["publication_verified"])
        self.assertNotIn("private", output.getvalue())
        self.assertNotIn("invalid token", output.getvalue())


class InterruptionReportingTests(unittest.TestCase):
    def test_interruption_preserves_known_result_identities(self):
        api = Mock()
        public = Mock()
        api.report.return_value = {"rest_attempts": 3}
        public.report.return_value = {}

        def interrupt(api, public, prepared, result):
            result.predecessor = BASE
            result.expected_head = BASE
            result.observed_head = BASE
            result.confirmed_assets = {"candidate.pkg.tar.zst": 42}
            raise KeyboardInterrupt

        output = StringIO()

        with (
            patch("publication_orchestration.prepare_publication",
                  return_value=nullcontext(object())),
            patch("publication_orchestration.publish_prepared",
                  side_effect=interrupt),
        ):
            code = run_publisher(
                output=output, api=api, public=public,
                package="broot", environ={},
            )

        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(report["outcome"], "unresolved")
        self.assertEqual(report["reason"], "operation_interrupted")
        self.assertEqual(report["predecessor"], BASE)
        self.assertEqual(report["confirmed_assets"],
                         {"candidate.pkg.tar.zst": 42})
        self.assertFalse(report["publication_verified"])
        self.assertFalse(report["restoration_verified"])
        self.assertTrue(report["owner_attention"])
        self.assertEqual(report["cleanup"], "preserved")

        api.report.assert_called_once_with()
        public.report.assert_called_once_with()


class BoundariesTests(unittest.TestCase):
    def test_commit_boundary_rejects_duplicate_missing_unexpected_and_non_bytes(self):
        service = Service()
        service.api.admit_capacity()
        all_paths = [(path, b"bytes") for path in METADATA_PATHS]
        for additions in (all_paths[:-1], all_paths + [all_paths[0]],
                          all_paths[:-1] + [("other", b"bytes")], all_paths[:-1] + [(all_paths[-1][0], "encoded")]):
            with self.subTest(additions=additions), self.assertRaises(ValueError):
                service.api.commit_metadata("successor", expected_head=BASE, message="test", additions=additions)
        self.assertEqual(service.api.report()["graphql_mutation_attempts"], 0)

    def test_terminal_recovery_reads_never_resume_forward(self):
        service = Service()
        service.api.admit_capacity()
        service.api.get(METADATA_REF, recovery=True)
        with self.assertRaises(BudgetError):
            service.api.resume_after_verified_upload(rest_attempts=0)
        with self.assertRaises(BudgetError):
            service.api.get(METADATA_REF)

    def test_public_redirect_validation_and_delivery_error_classification(self):
        url = f"https://github.com/{admission.REPO}/releases/download/arch-repo/example"
        for location in ("http://release-assets.githubusercontent.com/x", "https://api.github.com/x",
                         "https://release-assets.githubusercontent.com@example.invalid/x",
                         "https://release-assets.githubusercontent.com:444/x", "https://localhost/x"):
            opener = Mock()
            opener.open.return_value = admission.response(url, status=302, fields={"Location": location})
            public = PublicMetadata(opener=opener)
            with self.assertRaises(PublicDeliveryError) as error:
                public.verify_asset(url, "example", 1, preparation.sha(b"x"))
            self.assertEqual(error.exception.kind, "http")
            opener.open.assert_called_once()
        opener = Mock()
        opener.open.side_effect = TimeoutError()
        with self.assertRaises(PublicDeliveryError) as error:
            PublicMetadata(opener=opener).verify_asset(url, "example", 1, preparation.sha(b"x"))
        self.assertEqual(error.exception.kind, "unavailable")

    def test_sequential_public_timeouts_are_cut_off_at_monotonic_deadline(self):
        clock = Clock()
        opened = []

        def slow(request, timeout):
            opened.append((clock.now, timeout))
            clock.advance(timeout)
            raise TimeoutError()

        public = PublicMetadata(opener=Mock(open=slow), monotonic=clock.read, sleep=clock.advance)
        self.assertFalse(public.converge(dict.fromkeys(METADATA_PATHS, b"data")))
        self.assertEqual(opened[-1][0], 590)
        self.assertEqual(len(opened), 60)
        self.assertEqual(clock.now, 600)

    def test_asset_redirect_chain_stops_after_two_follows(self):
        url = f"https://github.com/{admission.REPO}/releases/download/arch-repo/example"
        opener = Mock()
        opener.open.side_effect = lambda request, timeout: admission.response(
            request.full_url, status=302, fields={"Location": "https://release-assets.githubusercontent.com/loop"},
        )
        public = PublicMetadata(opener=opener)
        with self.assertRaisesRegex(PublicDeliveryError, "HTTP 302"):
            public.verify_asset(url, "example", 1, preparation.sha(b"x"))
        self.assertEqual(public.report(), {"public_attempts": 3, "public_redirects": 3,
                                         "public_followed_redirects": 2})

    def test_public_reader_does_not_wait_for_blocking_http_headers(self):
        release = threading.Event()
        opener = Mock(open=lambda *args, **kwargs: release.wait(2))
        public = PublicMetadata(opener=opener)
        try:
            with patch("publisher_public.METADATA_TIMEOUT", 0.05):
                started = time.monotonic()
                with self.assertRaisesRegex(PublicDeliveryError, "deadline"):
                    public.get(BASE, next(iter(METADATA_PATHS)), 1)
                self.assertLess(time.monotonic() - started, 0.5)
        finally:
            release.set()

    def test_native_process_times_out_while_stdout_is_open_and_caps_output(self):
        started = time.monotonic()
        with self.assertRaisesRegex(PreparationError, "Cannot run"):
            read_native([sys.executable, "-c", "import time; time.sleep(5)"], 32, timeout=0.1)
        self.assertLess(time.monotonic() - started, 1)
        with self.assertRaisesRegex(PreparationError, "output exceeds"):
            read_native([sys.executable, "-c", "print('x' * 1000)"], 32, timeout=1)
        self.assertEqual(read_native([sys.executable, "-c", "print('ok')"], 3), b"ok\n")


@unittest.skipUnless(shutil.which("zstd"), "requires zstd fixtures")
class OperatorRecoveryTests(preparation.ScratchTests):
    def setUp(self):
        super().setUp()
        self.checkout = self.root / "checkout"
        self.checkout.mkdir()
        self.workflow = self.checkout / RECOVERY_WORKFLOW
        self.workflow.parent.mkdir(parents=True)
        self.workflow.write_text("[intentionally invalid fixture YAML\n")
        self.git("init", "-q")
        self.git("add", RECOVERY_WORKFLOW)
        self.git("commit", "-qm", "Synthetic approved recovery workflow")
        self.configure()

    def git(self, *args):
        return subprocess.run(["git", "-C", self.checkout, "-c", "user.name=Fixture",
                               "-c", "user.email=fixture@example.invalid", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def configure(self):
        revision = self.git("rev-parse", "HEAD")
        self.service = Service(revision, operator=True)
        repository = {"id": admission.REPOSITORY_ID, "full_name": admission.REPO}
        self.inputs = {"restore": True, "expected_revision": revision,
                       "expected_current_head": SUCCESSOR, "restoration_source": BASE}
        event = self.root / "dispatch.json"
        event.write_text(json.dumps({"repository": repository, "ref": "main", "workflow": RECOVERY_WORKFLOW,
                                     "inputs": self.inputs | {"restore": "true"}}))
        self.environ = {"GITHUB_REPOSITORY": admission.REPO, "GITHUB_REPOSITORY_ID": str(admission.REPOSITORY_ID),
                        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_EVENT_PATH": str(event),
                        "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": revision, "GITHUB_WORKFLOW_SHA": revision,
                        "GITHUB_WORKFLOW_REF": f"{admission.REPO}/{RECOVERY_WORKFLOW}@refs/heads/main",
                        "GITHUB_RUN_ID": str(admission.RUN_ID), "GITHUB_RUN_ATTEMPT": str(admission.ATTEMPT),
                        "GITHUB_JOB": RECOVERY_JOB_ID}
        self.compare_url = f"{API}/{REPO_PATH}/compare/{BASE}...{SUCCESSOR}?per_page=1&page=1"
        self.service.admission_routes = {
            admission.ATTEMPT_URL: {
                "id": admission.RUN_ID, "run_attempt": admission.ATTEMPT, "repository": repository,
                "head_repository": repository, "status": "in_progress", "event": "workflow_dispatch",
                "head_sha": revision, "head_branch": "main", "path": RECOVERY_WORKFLOW, "conclusion": None,
            },
            admission.JOBS_URL: {"total_count": 1, "jobs": [{"id": 99180889, "name": RECOVERY_JOB_NAME, "status": "in_progress",
                                 "conclusion": None, "run_id": admission.RUN_ID, "head_sha": revision}]},
            self.compare_url: {"status": "ahead", "ahead_by": 1, "behind_by": 0,
                               "base_commit": {"sha": BASE}, "merge_base_commit": {"sha": BASE}},
        }
        seed = self.root / "source"
        seed.mkdir(exist_ok=True)
        retained = preparation.entry("yazi")
        preparation.metadata_archives(seed, {"yazi": retained})
        for name in DATABASES:
            signature_path(seed / name).write_bytes(b"operator-fixture:" + git_blob((seed / name).read_bytes()).encode())
        self.exact = metadata_bytes(seed)
        self.service.add_revision(BASE, self.exact)
        self.service.add_revision(SUCCESSOR, dict.fromkeys(METADATA_PATHS, b"previous failed upload revision"), (BASE,))
        self.service.head = SUCCESSOR
        for name, asset in preparation.assets_for(retained).items():
            self.service.add_asset(name, asset.size, asset.digest, identity=asset.id)

    def recover(self, output=None):
        def verify(payload, signature):
            self.assertEqual(signature.read_bytes(), b"operator-fixture:" + git_blob(payload.read_bytes()).encode())

        with patch("publication_recovery.verification_keyring", return_value=verify):
            arguments = {"root": self.checkout, "inputs": self.inputs, "environ": self.environ,
                         "api": self.service.api, "public": self.service.public}
            if output is not None:
                return run_operator_recovery(output=output, **arguments)
            return recover_publication(**arguments)

    def test_operator_restores_without_runtime_workflow_or_environment_policy_reads(self):
        for number in range(200):
            self.service.add_asset(f"old-{number}", 1, "sha256:" + "c" * 64)
        self.service.commit_effects = ["lost"]
        output = StringIO()
        self.assertEqual(self.recover(output), 0)
        result = json.loads(output.getvalue())
        self.assertEqual((result["outcome"], result["restored"], result["predecessor"]),
                         ("predecessor_restored", RESTORED, BASE))
        self.assertFalse(result["publication_verified"])
        self.assertTrue(result["restoration_verified"])
        self.assertEqual(result["operation"], "operator_restoration")
        self.assertEqual(result["expected_head"], SUCCESSOR)
        self.assertEqual(result["observed_head"], RESTORED)
        self.assertEqual(result["run_id"], admission.RUN_ID)
        self.assertEqual(result["run_attempt"], admission.ATTEMPT)
        self.assertEqual(self.service.attempted_commits, [(SUCCESSOR, self.exact)])
        self.assertEqual(json.loads(self.service.commits[RESTORED]["message"].split("\n\n", 1)[1]), {
            "schema": "packages-restoration-v1", "source": BASE,
            "metadata": {path: preparation.sha(data) for path, data in self.exact.items()},
        })
        self.assertEqual(result["requests"]["graphql_mutation_attempts"], 1)
        self.assertEqual(result["requests"]["rest_attempts"], 20)
        self.assertEqual(result["requests"]["recovery_rest_attempts"], 17)
        self.assertEqual(OPERATOR_REST_LIMIT, 23)
        for _ in range(OPERATOR_REST_LIMIT - 20):
            self.service.api.get(METADATA_REF, recovery=True)
        with self.assertRaises(BudgetError):
            self.service.api.get(METADATA_REF, recovery=True)
        self.assertEqual(self.service.api.report()["rest_attempts"], OPERATOR_REST_LIMIT)
        self.assertFalse(self.service.attempted_uploads or self.service.attempted_deletes)

    def test_operator_verifies_restoration_after_invalid_graphql_quota(self):
        def reply(request, timeout):
            handle = self.service.authenticated(request, timeout)
            if request.full_url == f"{API}/graphql":
                admission.set_quota_header(handle, "Reset", "invalid")
            return handle

        self.service.api_opener.open = reply
        result = self.recover()
        self.assertEqual(result.outcome, "predecessor_restored")
        self.assertEqual(result.restored, RESTORED)
        self.assertEqual(result.requests["graphql_mutation_attempts"], 1)
        self.assertEqual(result.requests["rest_attempts"], 18)
        self.assertEqual(self.service.attempted_commits, [(SUCCESSOR, self.exact)])

    def test_operator_rejects_wrong_runner_identity_and_dispatch_inputs(self):
        for name, value in (
            ("GITHUB_REPOSITORY", "T4T3Z0R/another-repository"),
            ("GITHUB_REPOSITORY_ID", "42"), ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_REF", "refs/heads/other"), ("GITHUB_SHA", BASE),
            ("GITHUB_WORKFLOW_REF", f"{admission.REPO}/.github/workflows/other.yml@refs/heads/main"),
            ("GITHUB_WORKFLOW_SHA", BASE), ("GITHUB_JOB", "other"),
            ("restore", "true"), ("restoration_source", COMPETITOR),
        ):
            with self.subTest(name=name):
                self.configure()
                dispatch = self.environ if name.startswith("GITHUB_") else self.inputs
                dispatch[name] = value
                output = StringIO()
                self.assertEqual(self.recover(output), 1)
                result = json.loads(output.getvalue())
                self.assertEqual(result["reason"], "operator_admission_rejected")
                self.assertEqual(result["requests"]["rest_attempts"], 0)
                self.assertTrue(result["owner_attention"])
                self.assertTrue(result["notification"]["message"])
                self.assertFalse(self.service.attempted_commits)

    def test_operator_rejects_wrong_github_execution_evidence(self):
        for endpoint, field, value in (
            (admission.ATTEMPT_URL, "run_attempt", admission.ATTEMPT + 1),
            (admission.ATTEMPT_URL, "repository", {"id": 42, "full_name": admission.REPO}),
            (admission.ATTEMPT_URL, "path", ".github/workflows/other.yml"),
            (admission.JOBS_URL, "run_id", admission.RUN_ID + 1),
            (admission.JOBS_URL, "run_attempt", admission.ATTEMPT + 1),
            (admission.JOBS_URL, "name", "Another job"),
            (admission.JOBS_URL, "status", "completed"),
            (admission.JOBS_URL, "head_branch", "other"),
        ):
            with self.subTest(field=field):
                self.configure()
                record = self.service.admission_routes[endpoint]
                if endpoint == admission.JOBS_URL:
                    record = record["jobs"][0]
                record[field] = value
                result = self.recover()
                self.assertEqual(result.reason, "operator_admission_rejected")
                self.assertFalse(result.restoration_verified or self.service.attempted_commits)

    def test_operator_rejects_dirty_checkout_before_github_reads(self):
        self.workflow.write_text("dirty")
        result = self.recover()
        self.assertEqual(result.reason, "operator_admission_rejected")
        self.assertEqual(result.requests["rest_attempts"], 0)

    def test_operator_transport_refuses_environment_policy_reads(self):
        for endpoint in ("environments/arch-repo-publish",
                         "environments/arch-repo-publish/deployment-branch-policies?per_page=100"):
            with self.assertRaisesRegex(ValueError, "Unauthorized admission endpoint"):
                self.service.api.admission_get(f"{REPO_PATH}/{endpoint}")
        self.assertEqual(self.service.api.report()["rest_attempts"], 0)

    def test_operator_refuses_wrong_head_or_unrelated_source(self):
        self.service.head = COMPETITOR
        self.assertEqual(self.recover().outcome, "unexpected_competing_state")
        self.configure()
        self.service.admission_routes[self.compare_url]["merge_base_commit"] = {"sha": COMPETITOR}
        self.assertEqual(self.recover().outcome, "restoration_failed")
        self.assertFalse(self.service.attempted_commits)

    def test_operator_refuses_missing_retained_asset(self):
        self.service.assets.pop(next(iter(self.service.assets)))
        self.assertEqual(self.recover().outcome, "restoration_failed")
        self.assertFalse(self.service.attempted_commits)


@unittest.skipUnless(all(shutil.which(tool) for tool in ("repo-add", "vercmp", "gpg", "bsdtar", "zstd")),
                     "requires native Arch repo-add, vercmp, GnuPG, bsdtar and zstd")
class NativePublicationTests(unittest.TestCase):
    def test_admission_through_restoration_of_native_signed_predecessor(self):
        fixture_type = admission.AdmissionTests
        self.addCleanup(fixture_type.doClassCleanups)
        fixture_type.setUpClass()
        dispatch = fixture_type("test_preparation_failure_after_admission_does_not_sign_or_mutate")
        self.addCleanup(dispatch.doCleanups)
        dispatch.setUp()
        signer = preparation.SigningTests("test_verifies_both_metadata_signatures_and_rejects_wrong_signer")
        self.addCleanup(signer.doCleanups)
        signer.setUp()
        service = Service(dispatch.revision)
        previous = signer.root / "previous"
        previous.mkdir()
        for name in ("broot", "yazi"):
            payload = previous / filename(name, "1-1", "x86_64")
            payload.write_bytes(preparation.package_bytes(name, "1-1", "x86_64")[0])
            signer.sign(payload, signature_path(payload))
        subprocess.run(["repo-add", "--include-sigs", previous / "t4t3z0r.db.tar.zst",
                        *sorted(previous.glob("*.pkg.tar.zst"))], check=True, capture_output=True)
        for name in DATABASES:
            path = previous / name
            path.unlink()
            path.with_name(name + ".tar.zst").rename(path)
            signer.sign(path, signature_path(path))
        exact = metadata_bytes(previous)
        service.add_revision(BASE, exact)
        retained = preparation.verify_metadata(previous, signer.verify)
        for name, asset in preparation.assets_for(*retained.values()).items():
            service.add_asset(name, asset.size, asset.digest, identity=asset.id)
        config = json.loads((dispatch.root / "arch/packages/manifest.json").read_text())["packages"]["broot"]
        fixed = verify_source_contract.verify("broot", config, dispatch.root)
        version = preparation.recipe_version((dispatch.root / fixed["recipe"]).read_text(), fixed["pkgver"], fixed["pkgrel"])
        self.assertGreater(preparation.vercmp(version, "1-1"), 0)
        new_name = filename("broot", version, "x86_64")
        preparation.zipped(dispatch.archive, {new_name: preparation.package_bytes("broot", version, "x86_64")[0]})
        dispatch.configure("broot")
        dispatch.event_file.write_text(json.dumps(dispatch.event))
        service.admission_routes = {admission.ATTEMPT_URL: dispatch.run, admission.JOBS_URL: dispatch.jobs,
                                    admission.ARTIFACT_URL: dispatch.artifact}
        service.commit_effects = ["invalid_lost", "lost"]
        with patch("publication_preparation.verification_keyring", return_value=signer.verify):
            result = publish(service.api, service.public, root=dispatch.root, package="broot", inputs=dispatch.inputs,
                             selected_source=dispatch.source, artifact_id=admission.ARTIFACT_ID,
                             archive=dispatch.archive, sign=signer.sign, environ=dispatch.environ)
        self.assertEqual(result.outcome, "predecessor_restored")
        self.assertEqual(service.files[RESTORED], exact)
        self.assertEqual(result.cleanup, "verified")
