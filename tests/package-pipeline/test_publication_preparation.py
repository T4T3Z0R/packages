import base64
import hashlib
import io
import json
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import warnings
import zipfile
from dataclasses import replace
from functools import partial
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from publication_admission import AdmissionError, ApprovedSource, recipe_version
from publication_preparation import build_successor, signature_path, verify_metadata, verify_successor
from publisher_candidate import Candidate, GameShellOutputs, PreparationError, extract_candidates, filename
from publisher_github import API, METADATA_REF, RELEASE_LOOKUP, REPO_PATH, Attempt, Response
from publisher_metadata import (
    DATABASES, METADATA_FILES, Entry, PublicMetadata, get_predecessor, gpg, read_databases,
    sign_detached, verify_signature,
)
from publisher_pool import ASSET_LIMIT, Asset, Inventory, read_inventory, vercmp, verify_pool
from verify_validation_source import noctalia_version

REVISION = "a" * 40
TREE = "b" * 40
RELEASE_ID = 123
PKG = "broot-2-1-x86_64.pkg.tar.zst"
SOURCE_DIGEST = "7" * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tar_zstd(members):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return subprocess.check_output(["zstd", "-q", "-c"], input=raw.getvalue())


def package_bytes(name, version, architecture):
    metadata = (
        f"pkgname = {name}\npkgbase = {name}\npkgver = {version}\n"
        f"arch = {architecture}\npkgdesc = Publisher test\n"
        "url = https://example.invalid\nbuilddate = 1\npackager = Test\n"
        "size = 15\nlicense = 0BSD\n"
    ).encode()
    return tar_zstd([(".PKGINFO", metadata), (f"usr/share/{name}", b"package payload")]), metadata


def zipped(path, members, *, evidence=None, extras=()):
    evidence = (
        {"package-names.txt": "\n".join(members) + "\n"} if evidence is None else evidence.copy()
    )
    evidence.setdefault("package-SHA256SUMS", "".join(f"{sha(data)}  {name}\n"
                                                    for name, data in members.items()))
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr("candidate/" + name, data)
        for name, data in evidence.items():
            archive.writestr("evidence/" + name, data)
        for name, data in extras:
            archive.writestr(name, data)
    return path


def approved(path, *, family="broot", version="2-1", source=REVISION):
    data = path.read_bytes()
    return ApprovedSource(family, REVISION, source, 7, 2, 9, "sha256:" + sha(data), len(data), version)


def entry(name, version="1-1", architecture="x86_64", payload=b"package", sig=b"test-signature"):
    package = filename(name, version, architecture)
    fields = {
        "FILENAME": package, "NAME": name, "VERSION": version, "ARCH": architecture,
        "CSIZE": len(payload), "SHA256SUM": sha(payload), "PGPSIG": base64.b64encode(sig).decode(),
    }
    desc = "".join(f"%{key}%\n{value}\n\n" for key, value in fields.items()).encode()
    return Entry(package, version, architecture, len(payload), sha(payload), sig,
                 desc, f"%FILES%\nusr/share/{name}\n".encode())


def metadata_archives(directory, records, *, desc_extras=(), files_extras=(), entries_without_files=()):
    db = []
    files = []
    for name, record in records.items():
        member = f"{name}-{record.version}"
        db.append((member + "/desc", record.desc))
        if name not in entries_without_files:
            files.extend(((member + "/desc", record.desc), (member + "/files", record.files)))
    db.extend(desc_extras)
    files.extend(files_extras)
    for name, members in zip(DATABASES, (db, files), strict=True):
        (directory / name).write_bytes(tar_zstd(members))


def assets_for(*entries):
    assets = {}
    for index, record in enumerate(entries, start=1):
        assets[record.filename] = Asset(2 * index, record.size, f"sha256:{record.sha256}")
        signature = Asset(2 * index + 1, len(record.signature), f"sha256:{sha(record.signature)}")
        assets[record.filename + ".sig"] = signature
    return assets


class ScratchTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)


@unittest.skipUnless(shutil.which("bsdtar") and shutil.which("zstd"), "requires bsdtar and zstd")
class CandidateTests(ScratchTests):
    def test_required_and_optional_members_and_epoch_filename(self):
        version = recipe_version("pkgver=2\npkgrel=1\nepoch=4\n", "2", 1)
        self.assertEqual(version, "4:2-1")
        members = {filename(name, version, "x86_64"): package_bytes(name, version, "x86_64")[0]
                   for name in ("broot", "broot-debug")}
        for index, names in enumerate((list(members), list(members)[:1])):
            archive = zipped(self.root / "candidate.zip", {name: members[name] for name in names})
            result = extract_candidates(approved(archive, version=version), archive, self.root / str(index))
            self.assertEqual(set(result), {"broot", "broot-debug"} if index == 0 else {"broot"})
            self.assertEqual(result["broot"].version, "4:2-1")
            self.assertEqual(result["broot"].path.name, PKG)
        self.assertEqual(recipe_version("epoch=0\n", "2", 1), "2-1")

    def test_required_split_members_cannot_be_omitted(self):
        cases = (
            ("ghostty", ("ghostty", "ghostty-shell-integration", "ghostty-nautilus"), "ghostty-terminfo"),
            ("syncthing", ("syncthing", "syncthing-discosrv"), "syncthing-relaysrv"),
            ("wezterm", ("wezterm",), "wezterm-debug"),
        )
        for family, members, omitted in cases:
            with self.subTest(family=family):
                packages = {
                    filename(name, "2-1", "x86_64"): package_bytes(name, "2-1", "x86_64")[0]
                    for name in (*members, omitted)
                }
                archive = zipped(self.root / f"{family}.zip", packages)
                self.assertEqual(set(extract_candidates(approved(archive, family=family), archive,
                                                        self.root / family)), {*members, omitted})
                del packages[filename(omitted, "2-1", "x86_64")]
                incomplete = zipped(self.root / f"{family}-incomplete.zip", packages)
                with self.assertRaisesRegex(PreparationError, "Missing required candidate family member"):
                    extract_candidates(approved(incomplete, family=family), incomplete,
                                       self.root / f"{family}-incomplete")

    def test_unrelated_packages_and_duplicate_candidate_identity_are_rejected(self):
        payload = package_bytes("broot", "2-1", "x86_64")[0]
        for index, (extra, message) in enumerate((
            ("yazi-2-1-x86_64.pkg.tar.zst", "Unexpected package filename"),
            ("broot-debug-2-1-x86_64.pkg.tar.zst", "Duplicate candidate package identity"),
        )):
            with self.subTest(extra=extra):
                archive = zipped(self.root / "candidate.zip", {PKG: payload, extra: payload})
                with self.assertRaisesRegex(PreparationError, message):
                    extract_candidates(approved(archive), archive, self.root / str(index))

    def test_metadata_architecture_or_full_version_must_match(self):
        for index, (version, arch) in enumerate((("2-1", "any"), ("2-4", "x86_64"), ("1:2-1", "x86_64"))):
            with self.subTest(version=version, architecture=arch):
                archive = zipped(self.root / "wrong.zip", {PKG: package_bytes("broot", version, arch)[0]})
                with self.assertRaisesRegex(PreparationError, "Package metadata disagrees"):
                    extract_candidates(approved(archive), archive, self.root / str(index))

    def test_archive_substitution_and_wrong_checksums(self):
        path = zipped(self.root / "candidate.zip", {PKG: b"one"})
        accepted = approved(path)
        data = path.read_bytes()
        path.write_bytes(b"Z" + data[1:])
        with self.assertRaisesRegex(AdmissionError, "archive digest mismatch"):
            extract_candidates(accepted, path, self.root / "substituted")
        path = zipped(path, {PKG: b"one"}, evidence={
            "package-names.txt": PKG + "\n",
            "package-SHA256SUMS": sha(b"two") + f"  {PKG}\n",
        })
        with self.assertRaisesRegex(PreparationError, "Candidate checksum mismatch"):
            extract_candidates(approved(path), path, self.root / "wrong-checksum")

    def test_malformed_or_unsafe_zip_contents(self):
        symlink = zipfile.ZipInfo("candidate/link.pkg.tar.zst")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        for index, (member, message) in enumerate((
            ("../escape", "Unsafe"), ("/absolute", "Unsafe"), ("evidence\\escape", "Unsafe"),
            (f"candidate/{PKG}", "duplicate"), (symlink, "Nonregular"),
            (f"candidate/{PKG}.sig", "signing material"), ("evidence/private-key.asc", "signing material"),
        )):
            with self.subTest(member=member), warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                archive = zipped(self.root / "unsafe.zip", {PKG: b"fixture"}, extras=((member, b"x"),))
                with self.assertRaisesRegex(PreparationError, message):
                    extract_candidates(approved(archive), archive, self.root / str(index))
        archive.write_bytes(b"invalid zip")
        with self.assertRaisesRegex(PreparationError, "Cannot read candidate ZIP"):
            extract_candidates(approved(archive), archive, self.root / "malformed")

    def test_missing_name_evidence_and_partial_checksum_list(self):
        for evidence, message in (
            ({}, "Missing or oversized"),
            ({"package-SHA256SUMS": sha(b"different") + "  unknown.pkg.tar.zst\n"},
             "do not cover exact package files"),
        ):
            with self.subTest(evidence=evidence), tempfile.TemporaryDirectory(dir=self.root) as temp:
                path = zipped(self.root / "missing.zip", {PKG: b"package"}, evidence=evidence)
                with self.assertRaisesRegex(PreparationError, message):
                    extract_candidates(approved(path), path, Path(temp) / "candidate")

    def test_generated_workflow_artifact_layouts(self):
        tag = "v2.0.0"
        custom_version = f"2.0.custom.{REVISION[:8]}"
        template = (ROOT / "arch/noctalia-custom/PKGBUILD.in").read_text()
        tag_evidence = {"tag": tag, "tag_object": REVISION, "target": TREE,
                        "verification": {"verified": True, "reason": "valid"}}
        cases = (
            ("gameshell", REVISION, "2.0-1", "any", "GameShell-source.tar.gz",
             {"game-archive-SHA256SUMS": f"{SOURCE_DIGEST}  gameshell.sh\n"}),
            ("noctalia-custom", REVISION, f"{custom_version}-2", "x86_64", "noctalia-src.tar.gz",
             {"rendered-PKGBUILD": template.replace("@PKGVER@", custom_version)
              .replace("@SOURCE_SHA256@", SOURCE_DIGEST)}),
            ("noctalia-greeter-t4t3z0r", tag, "2.0.0-1", "x86_64", "noctalia-greeter-src.tar.gz",
             {"upstream-tag-verification.json": json.dumps(tag_evidence)}),
        )
        for family, source, version, arch, source_file, evidence in cases:
            with self.subTest(family=family):
                file = filename(family, version, arch)
                data, metadata = package_bytes(family, version, arch)
                archive = zipped(self.root / "generated.zip", {file: data},
                                 evidence=evidence | {"PKGINFO": metadata, "source-SHA256SUMS":
                                                      f"{SOURCE_DIGEST}  {source_file}\n"})
                pkgver, pkgrel = version.rsplit("-", 1)
                outputs = GameShellOutputs(source, pkgver, pkgrel, file) if family == "gameshell" else None
                source_record = approved(archive, family=family, version=f"@PKGVER@-{pkgrel}", source=source)
                if family == "noctalia-custom":
                    source_record = replace(source_record, pkgver=custom_version)
                    with self.assertRaisesRegex(PreparationError, "approved commit and release"):
                        extract_candidates(replace(source_record, pkgver=f"9.0.custom.{REVISION[:8]}"),
                                           archive, self.root / "wrong-version", template=template)
                if family == "noctalia-greeter-t4t3z0r":
                    source_record = replace(source_record, source_tag_object=REVISION, source_commit=TREE)
                    for field in ("source_tag_object", "source_commit"):
                        with self.subTest(field=field), self.assertRaisesRegex(PreparationError, "annotated-tag"):
                            extract_candidates(replace(source_record, **{field: "e" * 40}),
                                               archive, self.root / f"wrong-{field}")
                result = extract_candidates(source_record, archive, self.root / family,
                                            gameshell=outputs, template=template)
                self.assertEqual(result[family].version, version)
                if outputs:
                    with self.assertRaisesRegex(PreparationError, "GameShell detection outputs"):
                        extract_candidates(source_record, archive, self.root / "bad-source",
                                           gameshell=replace(outputs, source_sha=TREE))


class PredecessorRetrievalTests(ScratchTests):
    def setUp(self):
        super().setUp()
        self.content = {f"x86_64/{name}": name.encode() for name in METADATA_FILES}
        self.entries = [
            {"path": path, "type": "blob", "mode": "100644", "size": len(data),
             "sha": hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()}
            for path, data in self.content.items()
        ]
        self.tree = {"sha": TREE, "truncated": False, "tree": self.entries}
        self.routes = {
            METADATA_REF: {"ref": "refs/heads/repo-metadata", "object": {"type": "commit", "sha": REVISION}},
            f"{REPO_PATH}/git/commits/{REVISION}": {
                "sha": REVISION, "tree": {"sha": TREE}, "parents": [], "message": "Seed metadata",
            },
            f"{REPO_PATH}/git/trees/{TREE}?recursive=1": self.tree,
        }
        self.api = Mock()
        self.api.get.side_effect = self.routes.__getitem__
        self.opener = Mock()
        self.opener.open.side_effect = self.serve
        self.public = PublicMetadata(opener=self.opener)

    def serve(self, request, timeout):
        prefix = f"https://raw.githubusercontent.com/T4T3Z0R/packages/{REVISION}/"
        self.assertTrue(request.full_url.startswith(prefix))
        self.assertIsNone(request.get_header("Authorization"))
        payload = self.content[request.full_url.removeprefix(prefix)]
        handle = io.BytesIO(payload)
        handle.getcode = lambda: 200
        return handle

    def test_fetches_exact_regular_blobs_at_observed_head(self):
        dest = self.root / "metadata"
        self.assertEqual(get_predecessor(self.api, self.public, dest), REVISION)
        self.assertEqual(self.api.get.call_count, 3)
        self.assertEqual({path.name: path.read_bytes() for path in dest.iterdir()},
                         {Path(name).name: data for name, data in self.content.items()})
        self.assertEqual(self.public.report(), {"public_attempts": 4, "public_redirects": 0,
                                               "public_followed_redirects": 0})
        with self.assertRaisesRegex(PreparationError, "request limit"):
            self.public.get(REVISION, "x86_64/t4t3z0r.db", 1)

    def test_missing_head_and_missing_or_nonregular_predecessor_refuse_before_raw_reads(self):
        initial = self.routes[METADATA_REF]
        self.routes[METADATA_REF] = {}
        with self.assertRaisesRegex(PreparationError, "Missing authoritative"):
            get_predecessor(self.api, self.public, self.root / "no-head")
        self.routes[METADATA_REF] = initial
        self.tree["tree"] = self.entries[:-1]
        with self.assertRaisesRegex(PreparationError, "Missing required"):
            get_predecessor(self.api, self.public, self.root / "no-blob")
        self.tree["tree"] = self.entries
        self.entries[0]["mode"] = "120000"
        with self.assertRaisesRegex(PreparationError, "malformed regular"):
            get_predecessor(self.api, self.public, self.root / "symlink")
        self.opener.open.assert_not_called()

    def test_rejects_raw_substitution_and_counts_http_failures(self):
        self.content["x86_64/t4t3z0r.db"] = b"Z4t3z0r.db"
        with self.assertRaisesRegex(PreparationError, "differ from Git blob"):
            get_predecessor(self.api, self.public, self.root / "substituted")
        self.opener.open.side_effect = urllib.error.HTTPError("https://example.invalid", 302, "", None, None)
        with self.assertRaisesRegex(PreparationError, "HTTP 302"):
            self.public.get(REVISION, "x86_64/t4t3z0r.db", 1)
        self.assertEqual(self.public.report(), {"public_attempts": 2, "public_redirects": 1,
                                               "public_followed_redirects": 0})


@unittest.skipUnless(shutil.which("zstd"), "requires zstd")
class DatabaseTests(ScratchTests):
    def test_independent_database_parser_checks_membership_and_descriptions(self):
        record = entry("broot", "1:2-1")
        metadata_archives(self.root, {"broot": record})
        self.assertEqual(read_databases(self.root), {"broot": record})
        metadata_archives(self.root, {"broot": record}, entries_without_files={"broot"})
        with self.assertRaisesRegex(PreparationError, "memberships differ"):
            read_databases(self.root)
        metadata_archives(
            self.root, {"broot": record, "yazi": entry("yazi")}, entries_without_files={"broot"},
            files_extras=(("broot-1:2-1/desc", record.desc.replace(b"broot", b"other")),
                          ("broot-1:2-1/files", record.files)),
        )
        with self.assertRaisesRegex(PreparationError, "descriptions differ"):
            read_databases(self.root)

    def test_duplicate_unsafe_and_malformed_metadata(self):
        record = entry("broot")
        for extra in (("broot-1-1/desc", record.desc), ("../desc", record.desc)):
            metadata_archives(self.root, {"broot": record}, desc_extras=(extra,))
            with self.assertRaisesRegex(PreparationError, "Unsafe or duplicate"):
                read_databases(self.root)
        metadata_archives(self.root, {"broot": replace(record, desc=record.desc + b"%ARCH%\nany\n\n")})
        with self.assertRaisesRegex(PreparationError, "duplicate database field"):
            read_databases(self.root)
        (self.root / DATABASES[0]).write_bytes(b"invalid archive")
        with self.assertRaisesRegex(PreparationError, "must use zstd"):
            read_databases(self.root)

    def test_successor_rejects_unauthorized_membership_content_and_candidate_metadata(self):
        unrelated = entry("yazi")
        previous = {"broot": entry("broot"), "yazi": unrelated}
        payload = self.root / PKG
        payload.write_bytes(b"candidate")
        signature_path(payload).write_bytes(b"signature")
        package = Candidate("broot", "2-1", "x86_64", payload, sha(b"candidate"), len(b"candidate"))
        candidates = {"broot": package}
        proposed = entry("broot", "2-1", payload=b"candidate", sig=b"signature")
        successor = {"broot": proposed, "yazi": unrelated}
        verify = Mock()
        verify_successor(previous, successor, candidates, verify)
        cases = (
            ({"broot": proposed}, "unauthorized additions or removals"),
            (successor | {"gameshell": entry("gameshell")}, "unauthorized additions or removals"),
            (successor | {"yazi": replace(unrelated, desc=b"edited")}, "modified unrelated"),
            (successor | {"yazi": replace(unrelated, files=b"edited")}, "modified unrelated"),
            (successor | {"broot": replace(proposed, sha256=sha(b"wrong"))}, "does not match signed candidate"),
            (successor | {"broot": replace(proposed, signature=b"wrong")}, "does not match signed candidate"),
        )
        for changed, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(PreparationError, message):
                verify_successor(previous, changed, candidates, verify)
        payload.write_bytes(b"changed candidate")
        with self.assertRaisesRegex(PreparationError, "candidate bytes changed"):
            verify_successor(previous, successor, candidates, verify)


def api_asset(identity):
    return {"id": identity, "name": f"asset-{identity}", "size": 1,
            "state": "uploaded", "url": f"{API}/{REPO_PATH}/releases/assets/{identity}"}


class InventoryTests(ScratchTests):
    def setUp(self):
        super().setUp()
        self.api = Mock()
        url = f"{API}/{REPO_PATH}/releases/{RELEASE_ID}"
        self.release = {"id": RELEASE_ID, "tag_name": "arch-repo", "draft": False,
                        "url": url, "assets_url": url + "/assets"}
        self.api.get.return_value = self.release

    def page(self, records, *, next_page=None, last=None):
        url = f"{API}/repositories/1345506543/releases/{RELEASE_ID}/assets"
        links = tuple(f'<{url}?page={page}&per_page=100>; rel="{relation}"'
                      for relation, page in (("next", next_page), ("last", last)) if page is not None)
        return Response(Attempt("rest"), json.dumps(records).encode(), links)

    def test_complete_300_asset_inventory_uses_four_requests(self):
        records = [api_asset(i) for i in range(1, ASSET_LIMIT + 1)]
        self.api.get_response.side_effect = [
            self.page(records[:100], next_page=2, last=3),
            self.page(records[100:200], next_page=3, last=3),
            self.page(records[200:], last=3),
        ]
        inventory = read_inventory(self.api)
        self.assertEqual((inventory.release_id, len(inventory.assets)), (RELEASE_ID, ASSET_LIMIT))
        self.api.get.assert_called_once_with(RELEASE_LOOKUP, recovery=False)
        self.assertEqual(self.api.get_response.call_count, 3)

    def test_bad_release_identity_duplicate_asset_and_incomplete_pagination(self):
        self.release["tag_name"] = "other"
        with self.assertRaisesRegex(PreparationError, "Unexpected production"):
            read_inventory(self.api)
        self.release["tag_name"] = "arch-repo"
        records = [api_asset(i) for i in range(1, 101)]
        self.api.get_response.return_value = self.page(records, next_page=2, last=4)
        with self.assertRaisesRegex(PreparationError, "300-asset"):
            read_inventory(self.api)
        for page, message in (
            (self.page(records[:1], next_page=2), "Incomplete release asset page"),
            (self.page([api_asset(1), api_asset(1) | {"name": "other"}]), "Duplicate or incomplete"),
            (self.page([api_asset(1), api_asset(2) | {"name": "asset-1"}]), "Duplicate or incomplete"),
            (self.page([api_asset(1) | {"size": None}]), "Duplicate or incomplete"),
            (self.page(records, last=3), "Incomplete release asset pagination"),
        ):
            self.api.get_response.return_value = page
            with self.subTest(message=message), self.assertRaisesRegex(PreparationError, message):
                read_inventory(self.api)
        self.api.get_response.side_effect = [self.page(records, next_page=2), self.page([])]
        with self.assertRaisesRegex(PreparationError, "Incomplete release asset page"):
            read_inventory(self.api)

    def test_pool_requires_each_live_digest_pair_and_checks_collisions_and_capacity(self):
        unrelated = entry("yazi")
        good = assets_for(unrelated)
        candidate = Candidate("broot", "2-1", "x86_64", self.root / PKG, "", 0)
        candidates = {"broot": candidate}
        verify_pool(Inventory(RELEASE_ID, good), {"yazi": unrelated}, "broot", candidates)
        for name in (unrelated.filename, unrelated.filename + ".sig"):
            for record, message in (
                (None, "Missing predecessor release asset"),
                (replace(good[name], digest=None), "Unresolved predecessor asset SHA-256"),
                (replace(good[name], digest="sha256:" + "0" * 64), "asset digest differs"),
            ):
                with self.subTest(name=name, message=message):
                    failed = dict(good)
                    if record is None:
                        del failed[name]
                    else:
                        failed[name] = record
                    with self.assertRaisesRegex(PreparationError, message):
                        verify_pool(Inventory(RELEASE_ID, failed), {"yazi": unrelated}, "broot", candidates)
        for filename_collision in (PKG, PKG + ".sig"):
            with self.assertRaisesRegex(PreparationError, "filename collision"):
                verify_pool(Inventory(RELEASE_ID, good | {filename_collision: Asset(9, 1, None)}),
                            {"yazi": unrelated}, "broot", candidates)
        historical = {f"historic-{i}": Asset(i + 10, 1, None) for i in range(ASSET_LIMIT - 3)}
        with self.assertRaisesRegex(PreparationError, "Insufficient release asset capacity"):
            verify_pool(Inventory(RELEASE_ID, good | historical), {"yazi": unrelated}, "broot", candidates)

    def test_pool_requires_active_optional_companions_and_compatible_versions(self):
        debug = entry("broot-debug")
        candidate = Candidate("broot", "2-1", "x86_64", self.root / PKG, "", 0)
        with self.assertRaisesRegex(PreparationError, "already-published optional"):
            verify_pool(Inventory(RELEASE_ID, assets_for(debug)), {"broot-debug": debug},
                        "broot", {"broot": candidate})
        debug_candidate = replace(candidate, name="broot-debug", version="3-1")
        with self.assertRaisesRegex(PreparationError, "Incompatible"):
            verify_pool(Inventory(RELEASE_ID, assets_for(debug)), {"broot-debug": debug},
                        "broot", {"broot": candidate, "broot-debug": debug_candidate})


@unittest.skipUnless(shutil.which("gpg") and shutil.which("zstd"), "requires GnuPG and zstd")
class SigningFixture(ScratchTests):
    def setUp(self):
        super().setUp()
        self.signing = self.root / "signing"
        self.verifying = self.root / "verifying"
        self.signing.mkdir(mode=0o700)
        self.verifying.mkdir(mode=0o700)
        self.addCleanup(self.stop_agent)
        key_args = ["--pinentry-mode", "loopback", "--passphrase-fd", "0"]
        gpg(self.signing, *key_args, "--quick-generate-key", "Ephemeral Test <test@example.invalid>",
            "ed25519", "cert", "0", input_data=b"\n")
        primary, = self.fingerprints()
        for _ in range(2):
            gpg(self.signing, *key_args, "--quick-add-key", primary, "ed25519", "sign", "0",
                input_data=b"\n")
        self.primary, self.subkey, self.other_subkey = self.fingerprints()
        public = gpg(self.signing, "--export", self.primary)
        gpg(self.verifying, "--no-autostart", "--import", input_data=public)
        self.sign = partial(sign_detached, self.signing, subkey=self.subkey, passphrase=b"")
        self.verify = partial(verify_signature, self.verifying, subkey=self.subkey, primary=self.primary)

    def stop_agent(self):
        subprocess.run(["gpgconf", "--homedir", self.signing, "--kill", "gpg-agent"],
                       capture_output=True, check=False)

    def fingerprints(self):
        records = gpg(self.signing, "--with-colons", "--list-keys").decode().splitlines()
        return [line.split(":")[9] for line in records if line.startswith("fpr:")]


class SigningTests(SigningFixture):
    def test_verifies_both_metadata_signatures_and_rejects_wrong_signer(self):
        expected = {"broot": entry("broot")}
        metadata_archives(self.root, expected)
        for name in DATABASES:
            path = self.root / name
            self.sign(path, signature_path(path))
        self.assertEqual(verify_metadata(self.root, self.verify), expected)
        db = self.root / DATABASES[0]
        wrong = self.root / "wrong.sig"
        sign_detached(self.signing, db, wrong, subkey=self.other_subkey, passphrase=b"")
        wrong.replace(signature_path(db))
        with self.assertRaisesRegex(PreparationError, "required signing subkey"):
            verify_metadata(self.root, self.verify)

    def test_rejects_tampered_missing_and_multiple_metadata_signatures(self):
        metadata_archives(self.root, {"broot": entry("broot")})
        db = self.root / DATABASES[0]
        sig = signature_path(db)
        with self.assertRaisesRegex(PreparationError, "Missing or malformed"):
            verify_metadata(self.root, self.verify)
        self.sign(db, sig)
        valid = sig.read_bytes()
        sig.write_bytes(valid + valid)
        with self.assertRaisesRegex(PreparationError, "exactly one"):
            verify_metadata(self.root, self.verify)
        sig.write_bytes(valid)
        db.write_bytes(db.read_bytes() + b"extra")
        with self.assertRaisesRegex(PreparationError, "GnuPG operation failed"):
            verify_metadata(self.root, self.verify)

    @unittest.skipUnless(shutil.which("repo-add") and shutil.which("vercmp") and shutil.which("bsdtar"),
                         "requires native Arch repo-add, vercmp and bsdtar")
    def test_native_zstd_incremental_repo_add_updates_split_family_and_retains_unrelated_entries(self):
        seed = self.root / "predecessor"
        seed.mkdir()
        package_dir = self.root / "pool"
        package_dir.mkdir()

        def package(name, version):
            path = package_dir / filename(name, version, "x86_64")
            data, _ = package_bytes(name, version, "x86_64")
            path.write_bytes(data)
            return path, sha(data), len(data)

        old_main, _, _ = package("broot", "9-1")
        old_debug, _, _ = package("broot-debug", "9-1")
        old_unrelated, _, _ = package("yazi", "1-1")
        for payload in (old_main, old_debug, old_unrelated):
            self.sign(payload, signature_path(payload))
        subprocess.run(["repo-add", "--include-sigs", seed / "t4t3z0r.db.tar.zst",
                        old_main, old_debug, old_unrelated], check=True, capture_output=True)
        for name in DATABASES:
            target = seed / name
            target.unlink()
            target.with_name(name + ".tar.zst").rename(target)
            self.sign(target, signature_path(target))
        before = {name: (seed / name).read_bytes() for name in METADATA_FILES}
        entries = verify_metadata(seed, self.verify)

        upgraded, digest, size = package("broot", "1:2-1")
        debug, _, _ = package("broot-debug", "1:2-1")
        archive = zipped(self.root / "candidate.zip", {path.name: path.read_bytes() for path in (upgraded, debug)})
        candidates = extract_candidates(approved(archive, version="1:2-1"), archive, self.root / "candidate")
        self.assertEqual((candidates["broot"].sha256, candidates["broot"].size), (digest, size))
        verify_pool(Inventory(RELEASE_ID, assets_for(*entries.values())), entries, "broot", candidates)
        output = self.root / "successor"
        build_successor(seed, entries, candidates, output, self.sign, self.verify)
        actual = verify_metadata(output, self.verify)
        self.assertEqual(actual["broot"].version, "1:2-1")
        self.assertEqual(actual["broot-debug"].version, "1:2-1")
        self.assertEqual(actual["yazi"], entries["yazi"])
        self.assertEqual(set(path.name for path in output.iterdir()), set(METADATA_FILES))
        self.assertEqual({name: (seed / name).read_bytes() for name in METADATA_FILES}, before)


@unittest.skipUnless(shutil.which("vercmp"), "requires native Arch vercmp")
class NativeVersionTests(ScratchTests):
    def test_native_noctalia_version_matches_current_publication(self):
        name = "noctalia-custom"
        manifest = json.loads((ROOT / "arch/packages/manifest.json").read_text())
        template = (ROOT / "arch/noctalia-custom/PKGBUILD.in").read_text()
        pkgrel = next(line.removeprefix("pkgrel=") for line in template.splitlines()
                      if line.startswith("pkgrel="))
        version = recipe_version(template, noctalia_version(manifest["packages"][name]), pkgrel)
        published = "5.6.0.custom.23080f65-2"
        self.assertEqual(vercmp(version, published), 0)
        self.assertEqual(vercmp(version, "5.6.0.custom.0a0dd757-2"), 1)

    def test_native_epoch_pkgrel_and_non_increasing_replacement_rejection(self):
        self.assertEqual(vercmp("2:1-1", "1:99-99"), 1)
        self.assertEqual(vercmp("2:1-2", "2:1-1"), 1)
        previous = entry("broot", "1:2-2")
        inventory = Inventory(RELEASE_ID, assets_for(previous))
        for version in ("2-3", "1:2-1", "1:02-2"):
            with self.subTest(version=version):
                candidate = Candidate("broot", version, "x86_64",
                                      self.root / filename("broot", version, "x86_64"), "", 0)
                with self.assertRaisesRegex(PreparationError, "does not increase"):
                    verify_pool(inventory, {"broot": previous}, "broot", {"broot": candidate})
