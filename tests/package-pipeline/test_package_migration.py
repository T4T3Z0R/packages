import hashlib
import io
import json
import os
import shutil
import unittest
from contextlib import ExitStack
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

import test_publication_admission as admission
import test_publication_orchestration as orchestration
import test_publication_preparation as fixtures
from package_migration import inventory_digest, run_migration
from package_migration_admission import JOB_ID, JOB_NAME, LEGACY_WRITERS, WORKFLOW
from package_migration_transport import (
    ACTIVE_RUNS, DESTINATION_ID, HISTORY_LIMIT, HISTORY_PREFIX, METADATA_REFS, RELEASES, REST_LIMIT,
    WORKFLOWS, MigrationGitHub, MigrationPublic,
)
from pool_history import FAMILY_BY_PACKAGE
from pool_maintenance_evidence import SUPPORT_ASSETS
from publication_preparation import signature_path
from publisher_candidate import filename
from publisher_github import API, REPO_PATH, BudgetError
from publisher_metadata import DATABASES, gpg, sign_detached
from publisher_pool import Inventory, parse_asset

WEZTERM = "20240203.110809.5046fc22.r965.ge1eae81a5-1"
LEGACY_SOURCES = {
    "wezterm": (447124589, [WEZTERM]),
    "wezterm-debug": (447124632, [WEZTERM]),
    "noctalia-custom": (445853513, ["5.5.0.custom.3bef83ac-2", "5.6.0.custom.0a0dd757-2"]),
    "noctalia-greeter-t4t3z0r": (445845734, ["1.7.0-1"]),
}
REPOSITORY = {"full_name": admission.REPO, "id": admission.REPOSITORY_ID}


class Service(orchestration.Service):
    def __init__(self):
        super().__init__()
        self.head = None
        self.originals = {}
        self.original_bytes = {}
        self.release_link = False
        self.workflow_link = False
        self.active_writer = None
        self.hook = lambda request: None
        self.bad_upload_quota = False
        self.bad_final_quota = False
        self.request_log = []
        self.redirect_hosts = ["release-assets.githubusercontent.com", "objects.githubusercontent.com"]
        self.writers = [{"id": identity, "path": path, "state": "disabled_manually",
                         "url": f"{API}/{REPO_PATH}/actions/workflows/{identity}"}
                        for identity, path in enumerate(sorted(LEGACY_WRITERS), 100)]
        self.admission_routes = {
            admission.ATTEMPT_URL: {
                "id": admission.RUN_ID, "run_attempt": admission.ATTEMPT,
                "repository": REPOSITORY, "head_repository": REPOSITORY,
                "event": "workflow_dispatch", "status": "in_progress", "conclusion": None,
                "head_branch": "main", "head_sha": self.revision, "path": WORKFLOW,
            },
            admission.JOBS_URL: {"total_count": 1, "jobs": [{
                "id": 987, "name": JOB_NAME, "run_id": admission.RUN_ID, "run_attempt": admission.ATTEMPT,
                "status": "in_progress", "conclusion": None, "head_sha": self.revision, "head_branch": "main",
            }]},
        }

    @staticmethod
    def release(tag, identity):
        url = f"{API}/{REPO_PATH}/releases/{identity}"
        return {"id": identity, "tag_name": tag, "draft": False, "url": url, "assets_url": url + "/assets"}

    def source(self, package, identity):
        self.originals[HISTORY_PREFIX + package] = (identity, {})

    def original(self, package, name, content):
        tag = HISTORY_PREFIX + package
        assets = self.originals[tag][1]
        identity = assets[name]["id"] if name in assets else 30000 + len(self.original_bytes)
        assets[name] = {
            "name": name, "id": identity, "state": "uploaded", "size": len(content),
            "digest": "sha256:" + fixtures.sha(content), "label": None,
            "url": f"{API}/{REPO_PATH}/releases/assets/{identity}",
            "browser_download_url": f"https://github.com/{admission.REPO}/releases/download/{tag}/{name}",
        }
        self.original_bytes[tag, name] = content

    def destination(self, name, content):
        return self.add_asset(name, len(content), "sha256:" + fixtures.sha(content), data=content)

    def digest(self):
        sources = {tag: Inventory(identity, dict(map(parse_asset, assets.values())))
                   for tag, (identity, assets) in self.originals.items() if tag.startswith(HISTORY_PREFIX)}
        return inventory_digest(sources, Inventory(DESTINATION_ID, dict(map(parse_asset, self.assets.values()))))

    def authenticated(self, request, timeout):
        method = request.get_method()
        url = request.full_url
        self.request_log.append((method, url))
        assert request.get_header("Authorization") == f"Bearer {admission.TOKEN}"
        self.hook(request)
        if url == f"{API}/{RELEASES}":
            fields = admission.headers()
            if self.release_link:
                fields["Link"] = '<https://api.github.com/next>; rel="next"'
            return admission.response(url, [self.release("arch-repo", DESTINATION_ID)] + [
                self.release(tag, identity) for tag, (identity, _) in self.originals.items()
            ], fields=fields)
        if url == f"{API}/{METADATA_REFS}":
            data = [] if self.head is None else [{"ref": "refs/heads/repo-metadata",
                                                  "object": {"type": "commit", "sha": self.head}}]
            fields = admission.headers("graphql" if self.bad_final_quota and len(self.attempted_uploads) == 10
                                       else "core")
            return admission.response(url, data, fields=fields)
        if url == f"{API}/{WORKFLOWS}":
            fields = admission.headers()
            if self.workflow_link:
                fields["Link"] = '<https://api.github.com/next>; rel="next"'
            return admission.response(url, {"total_count": len(self.writers), "workflows": self.writers},
                                      fields=fields)
        if url in {f"{API}/{endpoint}" for endpoint in ACTIVE_RUNS}:
            runs = [self.active_writer] if self.active_writer and "status=waiting" in url else []
            return admission.response(url, {"total_count": len(runs), "workflow_runs": runs})
        for tag, (identity, assets) in self.originals.items():
            if url == f"{API}/{REPO_PATH}/releases/tags/{tag}":
                return admission.response(url, self.release(tag, identity))
            if url == f"{API}/{REPO_PATH}/releases/{identity}/assets?per_page=100&page=1":
                return admission.response(url, list(assets.values()))
        if method != "GET":
            assert method == "POST" and url.startswith(
                f"https://uploads.github.com/{REPO_PATH}/releases/{DESTINATION_ID}/assets?name=")
        return super().authenticated(request, timeout)

    def upload(self, request):
        name, = parse_qs(urlsplit(request.full_url).query)["name"]
        assert not isinstance(request.data, bytes)
        assert name not in self.assets
        data = request.data.read()
        assert len(data) == int(request.get_header("Content-length"))
        self.attempted_uploads.append(name)
        effect = self.upload_effects.pop(0) if self.upload_effects else "ok"
        if effect == "interrupt":
            raise KeyboardInterrupt()
        if effect == "absent":
            raise TimeoutError()
        if effect == "starter":
            self.add_asset(name, 0, None, state="starter")
            return admission.response(request.full_url, status=502)
        record = self.destination(name, data)
        if effect == "lost":
            raise TimeoutError()
        if effect == "malformed":
            return admission.response(request.full_url, body=b"{", status=201)
        if effect == "different-public-bytes":
            self.delivery[name] = data[::-1]
        fields = admission.headers()
        if self.bad_upload_quota:
            fields.pop("X-RateLimit-Reset")
        return admission.response(request.full_url, record, fields=fields, status=201)

    def public_request(self, request, timeout):
        assert not request.get_header("Authorization")
        target = urlsplit(request.full_url)
        tag, name = map(unquote, target.path.rsplit("/", 2)[-2:])
        hosts = ["github.com", *self.redirect_hosts]
        hop = hosts.index(target.netloc)
        if hop < len(hosts) - 1:
            return admission.response(request.full_url, status=302, fields={
                "Location": f"https://{hosts[hop + 1]}/{tag}/{name}?ticket=temporary-fixture-url",
            })
        payload = self.delivery[name] if tag == "arch-repo" else self.original_bytes[tag, name]
        return admission.response(request.full_url, fields={}, body=payload)


def fixture_verify(payload, signature):
    if signature.read_bytes() != b"test:" + fixtures.sha(payload.read_bytes()).encode():
        raise ValueError("Fixture signature differs")


class Scenario(fixtures.ScratchTests):
    def setUp(self):
        super().setUp()
        self.service = Service()
        self.event = self.root / "event.json"
        self.env = {
            "GITHUB_TOKEN": admission.TOKEN, "GITHUB_REPOSITORY": admission.REPO,
            "GITHUB_REPOSITORY_ID": str(admission.REPOSITORY_ID), "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main", "GITHUB_WORKFLOW_REF": f"{admission.REPO}/{WORKFLOW}@refs/heads/main",
            "GITHUB_SHA": self.service.revision, "GITHUB_WORKFLOW_SHA": self.service.revision, "GITHUB_JOB": JOB_ID,
            "GITHUB_EVENT_PATH": str(self.event), "GITHUB_RUN_ID": str(admission.RUN_ID),
            "GITHUB_RUN_ATTEMPT": str(admission.ATTEMPT),
        }

    def repository(self):
        payload = b"current-package"
        sig = self.signature(payload)
        self.entry = fixtures.entry("broot", "7-1", payload=payload, sig=sig)
        self.service.destination(self.entry.filename, payload)
        self.service.destination(self.entry.filename + ".sig", sig)
        for name in sorted(SUPPORT_ASSETS - {"t4t3z0r.db", "t4t3z0r.files", "t4t3z0r.db.sig", "t4t3z0r.files.sig"}):
            self.service.destination(name, name.encode())
        for name in DATABASES:
            metadata = self.metadata(name)
            self.service.destination(name, metadata)
            self.service.destination(name + ".sig", self.signature(metadata))

    def baseline(self, *, longest=False):
        self.repository()
        for package, (release, versions) in LEGACY_SOURCES.items():
            self.service.source(package, release)
            for version in versions:
                self.pair(package, version)
        for package in sorted(FAMILY_BY_PACKAGE.keys() - LEGACY_SOURCES.keys())[:HISTORY_LIMIT - 4]:
            self.service.source(package, 1000 + len(self.service.originals))
        if longest:
            self.pair("broot", "3-2")
            while len(self.service.assets) < 288:
                self.service.destination(f"extra-{len(self.service.assets)}", b"unchanged")
            # Even unrelated unfinished assets occupy slots.
            self.service.add_asset("extra-8", 0, None, identity=self.service.assets["extra-8"]["id"], state="starter")

    def pair(self, package, version, *, actual=None, sign=True):
        name = filename(package, version, "x86_64")
        payload = self.package(actual or package, version)
        signature = self.signature(payload) if sign else b"wrong-signature"
        self.service.original(package, name, payload)
        self.service.original(package, name + ".sig", signature)
        return name

    def copy_existing(self, name):
        content, = [payload for (_, candidate), payload in self.service.original_bytes.items() if candidate == name]
        self.service.destination(name, content)

    def execute(self, *, copy=True, digest=None, inputs_override=None, event_override=None, env_override=None,
                inventory_output=None, omit_inventory=False,
                omit_event_inventory=False):
        inputs = {"migrate": True, "copy": copy, "writers_quiesced": copy,
                  "expected_revision": self.service.revision,
                  "inventory_sha256": (self.service.digest() if digest is None else digest) if copy else "inspection-only"}
        inputs.update(inputs_override or {})
        if omit_inventory:
            inputs.pop("inventory_sha256")
        dispatch = {key: str(value).lower() if type(value) is bool else value for key, value in inputs.items()}
        dispatch.update(event_override or {})
        if omit_event_inventory:
            dispatch.pop("inventory_sha256")
        self.event.write_text(json.dumps({"repository": REPOSITORY, "ref": "main", "inputs": dispatch}))
        output, plan = io.StringIO(), io.StringIO()

        def git(root, *args, **kwargs):
            return {("--show-toplevel",): str(self.root), ("--verify", "HEAD"): self.service.revision,
                    ("--porcelain=v1", "--untracked-files=all"): ""}[args[1:]]

        with (patch.dict(os.environ, self.env | (env_override or {})),
              patch("package_migration.MigrationGitHub", side_effect=lambda: MigrationGitHub(opener=self.service.api_opener)),
              patch("package_migration.MigrationPublic", side_effect=lambda: MigrationPublic(opener=self.service.public_opener)),
              patch("package_migration.git", return_value="4096"),
              patch("package_migration_admission.git", side_effect=git), self.authentication()):
            code = run_migration(root=self.root, inputs=inputs, output=output, plan_output=plan,
                                 inventory_output=inventory_output)
        self.assertNotIn(admission.TOKEN, output.getvalue())
        self.assertNotIn("temporary-fixture-url", output.getvalue())
        result = json.loads(output.getvalue())
        self.assertEqual(code, 0 if result["migration_verified"] else 1)
        self.assertEqual(result["requests"]["graphql_mutation_attempts"], 0)
        self.assertEqual(result["requests"]["cleanup_delete_attempts"], 0)
        if plan.getvalue():
            self.assertEqual(json.loads(plan.getvalue()), result["plan"])
        return result


class PortableMigration(Scenario):
    def signature(self, payload):
        return b"test:" + fixtures.sha(payload).encode()

    def metadata(self, name):
        return name.encode() + b":fixture"

    def package(self, package, version):
        return f"{package} {version} x86_64".encode()

    def authentication(self):
        def metadata(directory, verify):
            for name in DATABASES:
                path = directory / name
                verify(path, signature_path(path))
            return {"broot": self.entry}

        def package(path):
            data = path.read_bytes()
            return (data, *data.decode().split())

        stack = ExitStack()
        stack.enter_context(patch("package_migration.verification_keyring", return_value=fixture_verify))
        stack.enter_context(patch("pool_history.verify_metadata", side_effect=metadata))
        stack.enter_context(patch("pool_history.package_info", side_effect=package))
        return stack

    def test_explicit_inspection_marker_preserves_digest_semantics(self):
        self.baseline()
        result = self.execute(copy=False)
        self.assertTrue(result["migration_verified"])
        self.assertEqual(result["outcome"], "inspection")
        self.assertIsNone(result["approved_inventory_sha256"])
        self.assertEqual(result["requests"]["upload_attempts"], 0)

    def test_hosted_input_contract_rejects_invalid_combinations(self):
        self.baseline()
        cases = (
            ("omitted inventory", dict(copy=False, omit_inventory=True)),
            ("empty inventory", dict(copy=False, inputs_override={"inventory_sha256": ""})),
            ("digest during inspection", dict(copy=False, inputs_override={"inventory_sha256": "a" * 64})),
            ("marker during copy", dict(copy=True, digest="inspection-only")),
            ("inspection with affirmative quiescence", dict(copy=False, inputs_override={"writers_quiesced": True})),
            ("copy without quiescence", dict(copy=True, inputs_override={"writers_quiesced": False})),
            ("event missing inventory", dict(copy=False, omit_event_inventory=True)),
            ("event inventory mismatch", dict(copy=False, event_override={"inventory_sha256": "a" * 64})),
            ("unexpected input", dict(copy=False, inputs_override={"unexpected": True})),
        )
        for name, options in cases:
            with self.subTest(case=name):
                result = self.execute(**options)
                self.assertFalse(result["migration_verified"])
                self.assertEqual(result["outcome"], "admission_failed")
                self.assertEqual(result["requests"]["rest_attempts"], 0)
                self.assertEqual(result["requests"]["upload_attempts"], 0)
                self.assertEqual(result["requests"]["cleanup_delete_attempts"], 0)

    def test_inspection_exports_exact_canonical_approved_inventory(self):
        self.baseline(longest=True)
        records = self.service.originals[HISTORY_PREFIX + "wezterm"][1]
        next(iter(records.values()))["label"] = "Original label — \"signed\"\n"
        self.service.assets["extra-8"]["label"] = "An incomplete upload"
        self.service.assets["extra-9"]["browser_download_url"] = None
        evidence = io.BytesIO()
        result = self.execute(copy=False, inventory_output=evidence)
        self.assertEqual(result["outcome"], "inspection")

        def review_assets(records):
            return {
                name: {field: item[field] for field in ("id", "size", "digest", "state", "label")}
                | {"public_url": item["browser_download_url"]}
                for name, item in records.items()
            }

        expected = {
            "sources": {tag: [identity, review_assets(assets)]
                        for tag, (identity, assets) in self.service.originals.items()},
            "destination": [DESTINATION_ID, review_assets(self.service.assets)],
        }
        data = evidence.getvalue()
        self.assertEqual(json.loads(data), expected)
        self.assertEqual(data, json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii"))
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(digest, result["observed_inventory_sha256"])
        self.assertEqual(digest, result["plan"]["inventory_sha256"])
        self.assertNotIn(b"temporary-fixture-url", data)
        self.assertNotIn(admission.TOKEN.encode(), data)
        self.assertFalse(self.service.attempted_uploads)

        copy_evidence = io.BytesIO()
        result = self.execute(digest=digest, inventory_output=copy_evidence)
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertEqual(copy_evidence.getvalue(), b"")

    def test_unapproved_inventory_url_is_never_exported(self):
        self.baseline()
        self.service.destination("unused-asset", b"unchanged")
        self.service.assets["unused-asset"]["browser_download_url"] = (
            "https://release-assets.githubusercontent.com/unused-asset?ticket=temporary-fixture-url"
        )
        evidence = io.BytesIO()
        result = self.execute(copy=False, inventory_output=evidence)
        self.assertEqual(result["outcome"], "inspection")
        self.assertEqual(evidence.getvalue(), b"")

    def test_inventory_output_failure_preserves_verified_inspection(self):
        class Unavailable(io.BytesIO):
            def write(self, data):
                raise OSError("fixture unavailable")

        self.baseline()
        report = self.execute(copy=False, inventory_output=Unavailable())
        self.assertEqual(report["outcome"], "inspection")
        self.assertEqual(report["observed_inventory_sha256"], self.service.digest())

    def test_copy_and_restart_preserve_exact_originals_existing_assets_and_support(self):
        self.baseline()
        original_bytes = dict(self.service.original_bytes)
        original_ids = json.dumps(self.service.originals, sort_keys=True)
        existing = self.service.assets.copy()
        inspection = self.execute(copy=False)
        self.assertEqual(inspection["outcome"], "inspection")
        self.assertEqual(len(inspection["plan"]["sources"]), 20)
        self.assertEqual(inspection["requests"]["rest_attempts"], 53)
        self.assertFalse(self.service.attempted_uploads)
        result = self.execute(digest=inspection["plan"]["inventory_sha256"])
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertEqual(result["requests"]["rest_attempts"], 244)
        self.assertEqual(result["requests"]["public_attempts"], 126)
        self.assertEqual(result["requests"]["original_transfers"], 30)
        self.assertEqual(len(result["confirmed_copies"]), 10)
        self.assertEqual(self.service.original_bytes, original_bytes)
        self.assertEqual(json.dumps(self.service.originals, sort_keys=True), original_ids)
        self.assertEqual({name: self.service.assets[name] for name in existing}, existing)
        self.assertEqual({name: self.service.delivery[name] for _, name in original_bytes},
                         {name: content for (_, name), content in original_bytes.items()})
        self.assertEqual(self.execute()["outcome"], "already_migrated")
        self.assertEqual(len(self.service.attempted_uploads), 10)

    def test_longest_batch_reconciles_lost_final_response_with_full_capacity(self):
        self.baseline(longest=True)
        self.service.upload_effects = ["ok"] * 11 + ["lost"]
        result = self.execute()
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertEqual(result["requests"]["rest_attempts"], REST_LIMIT)
        self.assertEqual(result["requests"]["public_attempts"], 144)
        self.assertEqual(result["requests"]["public_followed_redirects"], 96)
        self.assertEqual(sum(copy["reconciled"] for copy in result["confirmed_copies"].values()), 1)
        self.assertEqual(len(self.service.assets), 300)

    def test_lost_upload_stops_batch_then_resumes_partial_pair(self):
        self.baseline()
        self.service.upload_effects = ["lost"]
        result = self.execute()
        self.assertEqual(result["outcome"], "partial_migration")
        self.assertEqual(len(result["remaining"]), 9)
        self.assertEqual(len(self.service.attempted_uploads), 1)
        result = self.execute()
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertEqual(len(result["already_present"]), 1)
        self.assertEqual(len(set(self.service.attempted_uploads)), 10)

    def test_partial_pair_with_existing_signature(self):
        self.baseline()
        self.copy_existing(filename("wezterm", WEZTERM, "x86_64") + ".sig")
        result = self.execute()
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertEqual(len(result["already_present"]), 1)
        self.assertEqual(len(self.service.attempted_uploads), 9)

    def test_interrupt_after_first_copy_preserves_confirmed_copy_and_pending_identity(self):
        self.baseline()
        self.service.upload_effects = ["ok", "interrupt"]
        result = self.execute()
        self.assertEqual(result["outcome"], "uncertain")
        self.assertEqual(result["reason"], "execution_interrupted")
        self.assertEqual(len(result["confirmed_copies"]), 1)
        self.assertIsNotNone(result["unresolved"]["source"])
        self.assertEqual(self.execute()["outcome"], "verified_completion")

    def test_malformed_upload_receipt_is_reconciled_from_actual_inventory(self):
        self.baseline()
        self.service.upload_effects = ["malformed"]
        result = self.execute()
        self.assertEqual(result["outcome"], "partial_migration")
        self.assertEqual(len(result["confirmed_copies"]), 1)

    def test_upload_absence_or_starter_stops_without_retry(self):
        self.baseline()
        for effect, reason in (("absent", "upload_asset_absent"), ("starter", "upload_starter")):
            with self.subTest(effect=effect):
                self.service.upload_effects = [effect]
                result = self.execute()
                self.assertEqual(result["outcome"], "uncertain")
                self.assertEqual(result["reason"], reason)
                self.assertEqual(result["requests"]["upload_attempts"], 1)
        identity = result["unresolved"]["destination"]["id"]
        result = self.execute()
        self.assertEqual(result["reason"], "destination_filename_collision")
        self.assertEqual(result["unresolved"]["destination"]["id"], identity)
        self.assertEqual(result["requests"]["upload_attempts"], 0)

    def test_public_response_mismatch_after_copy_is_uncertain(self):
        self.baseline()
        self.service.upload_effects = ["different-public-bytes"]
        result = self.execute()
        self.assertEqual(result["outcome"], "uncertain")
        self.assertEqual(result["reason"], "uploaded_public_bytes_unverified")
        self.assertIsNotNone(result["unresolved"]["destination"]["id"])
        self.assertEqual(len(self.service.attempted_uploads), 1)

    def test_preexisting_collision_missing_digest_and_public_mismatch_block(self):
        self.baseline()
        name = filename("wezterm", WEZTERM, "x86_64")
        dest = self.service.destination(name, b"foreign")
        cases = (("foreign", None), ("missing", None), ("exact", b"wrong public body"))
        for case, body in cases:
            with self.subTest(case=case):
                if case == "missing":
                    dest["digest"] = None
                if case == "exact":
                    self.copy_existing(name)
                    self.service.delivery[name] = body
                result = self.execute()
                self.assertEqual(result["outcome"], "blocked")
                self.assertEqual(result["unresolved"]["destination"]["name"], name)
                self.assertFalse(self.service.attempted_uploads)

    def test_capacity_counts_unrelated_incomplete_asset(self):
        self.baseline(longest=True)
        self.service.add_asset("extra-starter", 0, None, state="starter", identity=29000)
        result = self.execute()
        self.assertEqual(result["reason"], "destination_capacity_exhausted")
        self.assertEqual(result["plan"]["capacity"]["occupied"], 289)
        self.assertFalse(self.service.attempted_uploads)

    def test_dispatch_rejects_untyped_unbound_or_unregistered_invocation(self):
        self.baseline()
        for inputs, dispatch, env in (
            ({"migrate": "true"}, {}, {}),
            ({"copy": 1}, {}, {}),
            ({"writers_quiesced": False}, {}, {}),
            ({}, {"inventory_sha256": "a" * 64}, {}),
            ({}, {"copy": 1}, {}),
            ({}, {}, {"GITHUB_JOB": JOB_ID + "-lookalike"}),
            ({}, {}, {"GITHUB_RUN_ATTEMPT": "0"}),
        ):
            with self.subTest(inputs=inputs, dispatch=dispatch, env=env):
                before = len(self.service.request_log)
                self.assertEqual(self.execute(inputs_override=inputs, event_override=dispatch,
                                              env_override=env)["outcome"], "admission_failed")
                self.assertEqual(len(self.service.request_log), before)
        self.assertFalse(self.service.attempted_uploads)

    def test_rejects_active_writer_and_undrained_disabled_writer(self):
        self.baseline()
        writer = self.service.writers[0]
        writer["state"] = "active"
        result = self.execute()
        self.assertEqual(result["reason"], "migration_job_or_legacy_writers_unverified")
        writer["state"] = "disabled_manually"
        self.service.active_writer = {"workflow_id": writer["id"], "path": writer["path"]}
        result = self.execute()
        self.assertEqual(result["reason"], "migration_job_or_legacy_writers_unverified")
        self.service.active_writer = None
        self.service.workflow_link = True
        self.assertEqual(self.execute()["reason"], "migration_job_or_legacy_writers_unverified")
        self.assertFalse(self.service.attempted_uploads)

    def test_copy_requires_retired_maintenance_registration_in_the_staged_revision(self):
        self.baseline()
        maintenance = ".github/workflows/maintain-package-history.yml"
        self.service.writers = [writer for writer in self.service.writers if writer["path"] != maintenance]
        self.assertEqual(len(self.service.writers), 13)
        result = self.execute()
        self.assertEqual(result["outcome"], "precondition_failed")
        self.assertEqual(result["reason"], "migration_job_or_legacy_writers_unverified")
        self.assertFalse(self.service.attempted_uploads)

    def test_rejects_changed_inventory_and_unexpected_release_pagination(self):
        self.baseline()
        digest = self.service.digest()
        name = self.entry.filename
        self.service.assets[name]["label"] = "changed"
        result = self.execute(digest=digest)
        self.assertEqual(result["reason"], "approved_inventory_changed")
        self.service.release_link = True
        result = self.execute()
        self.assertEqual(result["reason"], "historical_inventory_unverified")
        self.service.release_link = False
        self.service.source("unknown-family", 888)
        result = self.execute()
        self.assertEqual(result["reason"], "historical_inventory_unverified")
        self.assertFalse(self.service.attempted_uploads)

    def test_records_source_or_destination_mutation_between_uploads(self):
        self.baseline()
        target_name = filename("noctalia-custom", "5.5.0.custom.3bef83ac-2", "x86_64")
        for place in ("destination", "source"):
            with self.subTest(place=place):
                self.service = Service()
                self.baseline()

                def change(request):
                    if len(self.service.attempted_uploads) == 1:
                        if place == "destination":
                            self.service.destination("foreign", b"concurrent change")
                        else:
                            self.service.originals[HISTORY_PREFIX + "noctalia-custom"][1][target_name]["id"] = 29999

                self.service.hook = change
                result = self.execute()
                self.assertEqual(result["outcome"], "competing_state")
                self.assertEqual(len(result["confirmed_copies"]), 1)
                self.assertIsNotNone(result["unresolved"])

    def test_metadata_bootstrap_or_invalid_legacy_reference_stops_copy(self):
        self.baseline()
        self.service.head = "b" * 40
        self.assertEqual(self.execute()["reason"], "pre_bootstrap_metadata_state_unverified")
        self.service.head = None
        self.service.assets[self.entry.filename]["digest"] = "sha256:" + "a" * 64
        self.assertEqual(self.execute()["reason"], "legacy_package_reference_unverified")
        self.assertFalse(self.service.attempted_uploads)

    def test_rejects_nonmatching_required_split_versions(self):
        self.baseline()
        package = "wezterm-debug"
        self.service.originals[HISTORY_PREFIX + package][1].clear()
        self.pair(package, "1:1.7.0-1")
        result = self.execute()
        self.assertEqual(result["reason"], "incompatible_historical_family")
        self.assertEqual(result["unresolved"]["family"], "wezterm")
        self.assertFalse(self.service.attempted_uploads)

    def test_source_failures_leave_destination_untouched(self):
        for reason in ("missing", "corrupt", "starter", "wrong-name", "wrong-signature", "extra-suffix"):
            with self.subTest(reason=reason):
                self.service = Service()
                self.baseline()
                tag = HISTORY_PREFIX + "wezterm"
                name = filename("wezterm", WEZTERM, "x86_64")
                if reason == "missing":
                    del self.service.originals[tag][1][name + ".sig"]
                elif reason == "corrupt":
                    self.service.original_bytes[tag, name] += b"corrupt"
                elif reason == "starter":
                    self.service.originals[tag][1][name]["state"] = "starter"
                elif reason == "wrong-name":
                    self.pair("wezterm", WEZTERM, actual="broot")
                elif reason == "wrong-signature":
                    self.pair("wezterm", WEZTERM, sign=False)
                else:
                    self.service.original("wezterm", name + ".sig.sig", b"extra")
                result = self.execute()
                self.assertEqual(result["reason"], "original_package_authentication_failed")
                self.assertIsNotNone(result["unresolved"])
                self.assertFalse(self.service.attempted_uploads)

    def test_missing_upload_quota_does_not_block_migration(self):
        self.baseline()
        self.service.bad_upload_quota = True
        result = self.execute()
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertEqual(len(result["confirmed_copies"]), 10)
        uploads = [a for a in result["requests"]["attempts"] if a["operation"] == "upload"]
        self.assertTrue(all(a["rate_limit"]["Reset"] == "missing" for a in uploads))

    def test_terminal_verification_accepts_valid_response_with_wrong_quota_resource(self):
        self.baseline()
        self.service.bad_final_quota = True
        result = self.execute()
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertEqual(len(result["confirmed_copies"]), 10)
        self.assertEqual(self.service.request_log[-1], ("GET", f"{API}/{METADATA_REFS}"))
        self.assertEqual(result["requests"]["attempts"][-1]["rate_limit"]["Resource"], "graphql")

    def test_copy_transport_disallows_other_operation_profiles(self):
        with patch.dict(os.environ, GITHUB_TOKEN=admission.TOKEN):
            api = MigrationGitHub(opener=self.service.api_opener)
        api.admit_capacity(copy=False)
        for call in (
            lambda: api.arm_copy([object()]),
            lambda: api.delete_staged_asset(10),
            lambda: api.delete_maintenance_asset(10),
            lambda: api.upload_asset(DESTINATION_ID, "file", b"data"),
            lambda: api.commit_metadata("successor", expected_head="a" * 40, message="", additions=[]),
            lambda: api.get(f"{REPO_PATH}/releases/1/assets?per_page=100&page=1"),
            lambda: api.get(f"{REPO_PATH}/git/commits/" + "a" * 40),
            lambda: api.admission_get(f"{REPO_PATH}/actions/artifacts/99"),
        ):
            with self.assertRaises((ValueError, BudgetError)):
                call()
        self.assertEqual(len(self.service.request_log), 0)


@unittest.skipUnless(all(shutil.which(tool) for tool in ("gpg", "gpgconf", "bsdtar", "zstd")),
                     "requires GnuPG and native package archive tools")
class NativeMigration(Scenario, fixtures.SigningFixture):
    def signature(self, payload):
        path = self.root / "to-sign"
        path.write_bytes(payload)
        signed = signature_path(path)
        if signed.exists():
            signed.unlink()
        self.sign(path, signed)
        return signed.read_bytes()

    def metadata(self, name):
        fixtures.metadata_archives(self.root, {"broot": self.entry})
        return (self.root / name).read_bytes()

    def package(self, package, version):
        return fixtures.package_bytes(package, version, "x86_64")[0]

    def authentication(self):
        stack = ExitStack()
        key = gpg(self.signing, "--armor", "--export", self.primary).decode().rstrip("\n")
        stack.enter_context(patch("publication_preparation.git", return_value=key))
        stack.enter_context(patch("publication_preparation.SIGNING_PRIMARY", self.primary))
        stack.enter_context(patch("publication_preparation.SIGNING_SUBKEY", self.subkey))
        return stack

    def test_native_originals_keep_epoch_and_signature_bytes(self):
        self.baseline()
        name = self.pair("broot", "2:6-1")
        result = self.execute()
        self.assertEqual(result["outcome"], "verified_completion")
        self.assertIn("broot-6-1-x86_64.pkg.tar.zst", result["confirmed_copies"])
        self.assertEqual({item["package"]["version"] for item in result["plan"]["candidates"]
                          if item["package"]["filename"] == name}, {"2:6-1"})
        for (tag, asset), payload in self.service.original_bytes.items():
            self.assertEqual(self.service.delivery[asset], payload)

    def test_native_original_signed_by_different_subkey_is_rejected(self):
        self.baseline()
        tag = HISTORY_PREFIX + "wezterm"
        name = filename("wezterm", WEZTERM, "x86_64")
        payload = self.root / "payload"
        payload.write_bytes(self.service.original_bytes[tag, name])
        signature = signature_path(payload)
        sign_detached(self.signing, payload, signature, subkey=self.other_subkey, passphrase=b"")
        self.service.original("wezterm", name + ".sig", signature.read_bytes())
        result = self.execute()
        self.assertEqual(result["reason"], "original_package_authentication_failed")
        self.assertFalse(self.service.attempted_uploads)
