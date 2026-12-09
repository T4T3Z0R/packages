"""Offline boundary tests and Arch CI qualification for live predecessors."""

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "scripts/package-pipeline"
sys.path.insert(0, str(PIPELINE))
import live_publication as live
from native_package_version import compare_historical_versions, compare_versions
from release_asset_snapshot import read_snapshot
from test_workflow_credentials import load_workflow
from publication_fixture import CONFIG, RESULTS, setup_api


def package(name, version, arch="x86_64"):
    filename = f"{name}-{version.rsplit(':', 1)[-1]}-{arch}.pkg.tar.zst"
    return dict(name=name, version=version, architecture=arch, filename=filename)


def family(*packages):
    return live.package_index(list(packages))


def asset(data, identity):
    return {"id": identity, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "state": "uploaded", "updated_at": "2026-11-25T07:17:31Z"}


class OrderingPolicyTests(unittest.TestCase):
    def test_legacy_retention_versions_do_not_extend_ordinary_grammar(self):
        versions = ("+legacy-1.2.3", "0:1.0-1")
        with patch("native_package_version.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, "-1\n")) as execute:
            with self.assertRaisesRegex(ValueError, "Invalid full package version"):
                compare_versions(*versions)
            execute.assert_not_called()
            self.assertEqual(compare_historical_versions(*versions), -1)
            self.assertEqual(execute.call_args.args[0], ["vercmp", *versions])

    def test_comparator_refuses_partial_versions_before_execution(self):
        with patch("native_package_version.subprocess.run") as execute:
            for bad in ("1.0", "1.0-", "1.0-1.2.3", "x:1.0-1", "1:2:1.0-1", "1.0-1\n"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    compare_versions(bad, "1.0-1")
            execute.assert_not_called()

    def test_comparator_refuses_failure_unavailable_and_malformed_output(self):
        for failure in (FileNotFoundError("vercmp"), subprocess.CalledProcessError(1, ["vercmp"])):
            with patch("native_package_version.subprocess.run", side_effect=failure):
                with self.assertRaises(type(failure)):
                    compare_versions("1.0-2", "1.0-1")
        for output in ("", "1\n-1\n", " 1\n", "true\n", "2\n"):
            with patch("native_package_version.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, output)):
                with self.assertRaisesRegex(ValueError, "Invalid vercmp"):
                    compare_versions("1.0-2", "1.0-1")

    def test_equal_and_lower_outputs_are_ineligible_even_with_explicit_acceptance(self):
        predecessor = family(package("broot", "1.2-1"))
        for order, version in ((0, "1.2-1"), (0, "0:1.02-1"), (-1, "1.1-1")):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "requires advancement"):
                live.eligible("broot", predecessor, family(package("broot", version)),
                              explicit=True, compare=lambda *_: order)
        self.assertEqual(live.eligible("broot", predecessor, family(package("broot", "1.2-2")),
                                      explicit=False, compare=lambda *_: 1), predecessor)

    def test_first_publication_and_new_optional_output_are_distinct(self):
        candidate = family(package("broot", "2-1"), package("broot-debug", "2-1"))
        unrelated = family(package("yazi", "11-1"))
        with self.assertRaisesRegex(ValueError, "requires explicit"):
            live.eligible("broot", unrelated, candidate, explicit=False)
        self.assertEqual(live.eligible("broot", unrelated, candidate, explicit=True,
                                      compare=lambda *_: 0), {})
        existing = family(package("broot", "1-1"))
        self.assertEqual(live.eligible("broot", {**unrelated, **existing}, candidate,
                                      explicit=False, compare=lambda *_: 1), existing)

    def test_every_existing_output_is_compared(self):
        old = family(package("wezterm", "1-1"), package("wezterm-debug", "1-1"))
        new = family(package("wezterm", "2-1"), package("wezterm-debug", "2-1"))
        # Inject distinct decisions to ensure the control flow checks both outputs.
        compare = iter((1, 0))
        with self.assertRaisesRegex(ValueError, "wezterm-debug"):
            live.eligible("wezterm", old, new, explicit=False, compare=lambda *_: next(compare))

    def test_incomplete_mixed_and_wrong_architecture_families(self):
        old = family(package("broot", "1-1"), package("broot-debug", "1-1"))
        for family_name, predecessor, candidate, error in (
            ("broot", old, family(package("broot", "2-1")), "Missing existing optional"),
            ("wezterm", {}, family(package("wezterm", "2-1")), "Missing required"),
            ("wezterm", family(package("wezterm", "1-1")),
             family(package("wezterm", "2-1"), package("wezterm-debug", "2-1")), "Missing required"),
            ("broot", old, family(package("broot", "2-1"), package("broot-debug", "2-2")), "Mixed"),
            ("broot", family(package("broot", "1-1"), package("broot-debug", "1-2")),
             family(package("broot", "2-1"), package("broot-debug", "2-1")), "Mixed"),
            ("broot", old, family(package("broot", "2-1", "any")), "architecture"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                live.eligible(family_name, predecessor, candidate, explicit=True, compare=lambda *_: 1)


class LiveFixtureTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.old = package("yazi", "1:1.0-1")
        self.new = package("broot", "2-1")
        self.payloads = {name: name.encode() for name in live.METADATA - {"SHA256SUMS"}}
        for name in (self.old["filename"], self.old["filename"] + ".sig"):
            self.payloads[name] = name.encode()
        self.payloads["SHA256SUMS"] = "".join(
            f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in self.payloads.items()
        ).encode()
        self.snapshot = {
            "repository": live.REPOSITORY, "release": live.TAG, "release_id": 40,
            "assets": {name: asset(data, index)
                       for index, (name, data) in enumerate(self.payloads.items(), 1)},
        }
        key = self.root / "arch/keys" / live.KEY
        key.parent.mkdir(parents=True)
        key.write_bytes(self.payloads[live.KEY])
        self.stage = self.root / live.STAGING
        self.stage.mkdir(mode=0o700)
        signed = self.root / "package-output"
        signed.mkdir(mode=0o700)
        self.new_bytes = b"same verified unsigned bytes"
        (signed / self.new["filename"]).write_bytes(self.new_bytes)
        self.auth = {
            "operation": "ordinary",
            "repository": live.REPOSITORY, "package": "broot", "acceptance": {"mode": "explicit"},
            "files": [{**asset(self.new_bytes, 20), "filename": self.new["filename"]}],
            "run": 10, "execution_attempt": 1, "manifest_sha256": "a" * 64, "main": "old",
            "signing_subkey": "A" * 40,
        }

    def collect(self, *, read=None, verify=None):
        def download(name, record, destination):
            (destination / name).write_bytes(self.payloads[name])

        return live.collect(self.root, self.stage, read=read or (lambda: self.snapshot),
                            download=download, verify=verify or (lambda _: [self.old]))

    def test_missing_release_or_database_cannot_establish_absence(self):
        def unavailable():
            raise OSError("unavailable release")

        with self.assertRaisesRegex(OSError, "unavailable"):
            self.collect(read=unavailable)
        self.snapshot["assets"].pop("t4t3z0r.db")
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.collect()

    def test_downloaded_bytes_must_match_authoritative_digest(self):
        name = self.old["filename"]
        self.payloads[name] = b"x" * len(self.payloads[name])
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.collect()

    def test_missing_signature_inventory_is_not_absence(self):
        self.snapshot["assets"].pop(self.old["filename"] + ".sig")
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.collect()

    def test_multiple_observations_and_signed_metadata_must_agree(self):
        with self.assertRaisesRegex(ValueError, "database inventory"):
            self.collect(verify=lambda _: [])

    def test_changed_asset_after_download_fails_closed(self):
        changed = copy.deepcopy(self.snapshot)
        changed["assets"][self.old["filename"]]["id"] += 500
        reads = iter((self.snapshot, changed))
        with self.assertRaisesRegex(ValueError, "predecessor"):
            self.collect(read=lambda: next(reads))

    def test_eligibility_reuses_verified_predecessor_and_refuses_post_signing_changes(self):
        self.stage.rmdir()
        snapshot_digest = live.prepare(
            self.root, self.auth, lambda: {**self.auth, "main": "unrelated change"},
            read=lambda: self.snapshot,
            collect_live=lambda *_args, **_kwargs: self.collect(),
            inspect=lambda *_: family(self.new),
            compare=lambda *_: 0,
        )
        self.assertEqual(snapshot_digest, live.digest_json(self.snapshot))
        env = {"PACKAGE_NAME": "broot", "GITHUB_RUN_ID": "10", "GITHUB_RUN_ATTEMPT": "1",
               "TRANSPORT_DIGEST": "a" * 64, "PACKAGE_FILE": self.new["filename"],
               "SIGNING_SUBKEY": "A" * 40,
               live.AUTHORITY_ENV: hashlib.sha256(live.prepared_bytes(self.root)).hexdigest()}
        live.signing_inputs(self.root, env)
        output = self.root / "repo-output"
        output.mkdir(mode=0o700)
        for name, data in self.payloads.items():
            (output / name).write_bytes(data)
        (output / self.new["filename"]).write_bytes(self.new_bytes)
        (output / (self.new["filename"] + ".sig")).write_bytes(b"signature fixture")
        self.assertEqual(live.recheck(self.root, self.auth, read=lambda: self.snapshot,
                                      compare=lambda *_: 0), snapshot_digest)

        for change in ("release", "asset"):
            current = copy.deepcopy(self.snapshot)
            if change == "release":
                current["release_id"] += 1
            else:
                current["assets"][self.old["filename"]]["id"] += 50
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "predecessor"):
                live.recheck(self.root, self.auth, read=lambda: current, compare=lambda *_: 0)
        path = output / self.old["filename"]
        path.write_bytes(b"x" * path.stat().st_size)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            live.recheck(self.root, self.auth, read=lambda: self.snapshot, compare=lambda *_: 0)

    def test_verified_absence_needs_explicit_authority_before_recording_eligibility(self):
        self.stage.rmdir()
        historical = {**self.auth, "acceptance": {"mode": "source-selection"}}
        verified = []

        def collect(*_args, **_kwargs):
            current, packages = self.collect()
            verified.append(set(packages))
            return current, packages

        with self.assertRaisesRegex(ValueError, "First publication of broot requires explicit"):
            live.prepare(self.root, historical, lambda: historical, read=lambda: self.snapshot,
                         collect_live=collect, inspect=lambda *_: family(self.new))
        self.assertEqual(verified, [{"yazi"}])
        self.assertFalse((self.stage / "state.json").exists())

    def test_equal_rebuild_never_creates_signing_authority_for_either_payload(self):
        # Inspect both byte identities. Ordering is injected for this portable test.
        old = package("broot", self.new["version"])
        for payload in (self.new_bytes, b"different build output"):
            with self.subTest(payload=payload):
                self.stage.rmdir()
                path = self.root / "package-output" / self.new["filename"]
                path.write_bytes(payload)
                self.auth["files"] = [{**asset(payload, 20), "filename": path.name}]
                with self.assertRaisesRegex(ValueError, "requires advancement"):
                    live.prepare(self.root, self.auth, lambda: self.auth,
                                 collect_live=lambda *_a, **_kw: (self.snapshot, family(old)),
                                 inspect=lambda *_: family(self.new), compare=lambda *_: 0)
                self.assertFalse((self.stage / "state.json").exists())

        sentinel = self.root / "gpg-called"
        mock = self.root / "gpg"
        mock.write_text('#!/bin/sh\ntouch "$TEST_GPG_SENTINEL"\nexit 99\n')
        mock.chmod(0o755)
        result = subprocess.run(
            ["bash", "-ec", 'export PATH="$PWD:$PATH"; exec bash "$1"', "_",
             str(PIPELINE / "sign-approved-repository.sh")],
            cwd=self.root, capture_output=True, text=True,
            env={**os.environ, "ARCH_REPO_SIGNING_KEY": "offline fixture",
                 "ARCH_REPO_SIGNING_PASSPHRASE": "offline fixture",
                 "PACKAGE_FILE": self.new["filename"], "TEST_GPG_SENTINEL": str(sentinel)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Live predecessor check refused", result.stderr)
        self.assertFalse(sentinel.exists())

    def test_advancing_epoch_with_existing_candidate_filename_cannot_authorize_upload(self):
        self.stage.rmdir()
        newer = {**self.old, "version": "2:1.0-1"}
        auth = {**self.auth, "package": "yazi",
                "files": [{**self.auth["files"][0], "filename": self.old["filename"]}]}
        with self.assertRaisesRegex(ValueError, "Candidate asset already exists"):
            live.prepare(self.root, auth, lambda: auth, read=lambda: self.snapshot,
                         collect_live=lambda *_a, **_kw: self.collect(),
                         inspect=lambda *_: family(newer), compare=lambda *_: 1)
        self.assertFalse((self.stage / "state.json").exists())

    def test_rolling_resume_and_rollback_modes_cannot_create_ordinary_signing_authority(self):
        for operation in ("resume", "rollback", "historical-recovery"):
            with self.subTest(operation=operation):
                self.stage.rmdir()
                auth = {**self.auth, "operation": operation}
                with self.assertRaisesRegex(ValueError, "Unsupported publication operation"):
                    live.prepare(self.root, auth, lambda: auth, read=lambda: self.snapshot,
                                 collect_live=lambda *_a, **_kw: (self.snapshot, family(self.old)),
                                 inspect=lambda *_: family(self.new))
                self.assertFalse((self.stage / "state.json").exists())

    def test_later_remote_change_stops_shared_publisher_before_any_release_call(self):
        self.stage.rmdir()
        live.prepare(self.root, self.auth, lambda: self.auth, read=lambda: self.snapshot,
                     collect_live=lambda *_a, **_kw: self.collect(),
                     inspect=lambda *_: family(self.new), compare=lambda *_: 0)
        output = self.root / "repo-output"
        output.mkdir(mode=0o700)
        for name, data in self.payloads.items():
            (output / name).write_bytes(data)
        (output / self.new["filename"]).write_bytes(self.new_bytes)
        (output / (self.new["filename"] + ".sig")).write_bytes(b"new signature")
        (output / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(output.iterdir()) if path.name != "SHA256SUMS"
        ))
        (self.root / "archive-state.txt").write_text(f"broot\n{self.new['filename']}\n\n")
        env = {**os.environ, "SIGNING_SUBKEY": "A" * 40,
               "PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"]}
        config = setup_api(self.root, env, self.snapshot, self.payloads, family(self.old, self.new))
        config["refresh-1"] = [["replace-release", live.TAG]]
        (self.root / CONFIG).write_text(json.dumps(config))
        result = subprocess.run(
            ["bash", str(PIPELINE / "publish-repository.sh")],
            cwd=self.root, capture_output=True, text=True, env=env,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Live predecessor release or asset identity changed", result.stderr)
        self.assertEqual(json.loads((self.root / RESULTS).read_text())["operations"], [])


class SnapshotIdentityTests(unittest.TestCase):
    def test_inventory_ci_mode_uses_only_read_authority(self):
        workflow = load_workflow((ROOT / ".github/workflows/test-package-pipeline.yml").read_text())
        job = workflow["jobs"]["production-inventory"]
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertNotIn("environment", job)
        self.assertNotIn("secrets.", repr(job))
        self.assertIn("inputs.production_inventory", job["if"])
        self.assertIn("!inputs.production_inventory", workflow["jobs"]["validate"]["if"])
        self.assertIn("!inputs.production_inventory", workflow["jobs"]["release-api-probe"]["if"])
        self.assertEqual(job["steps"][-1]["env"]["GH_TOKEN"], "${{ github.token }}")
        self.assertIn("qualify_live_inventory.py", job["steps"][-1]["run"])

    def test_exact_release_and_asset_schema_rejects_ambiguity(self):
        payload = {"id": 21, "size": 4, "digest": "sha256:" + "a" * 64,
                   "name": "t4t3z0r.db", "state": "uploaded", "updated_at": "2026-11-25"}
        release = dict(id=40, tag_name=live.TAG, draft=False, prerelease=False)

        def read(document, assets):
            def api(*args):
                return json.dumps(document if "/tags/" in args[-1] else assets)
            return read_snapshot(api, live.REPOSITORY, live.TAG, rolling=True)

        self.assertEqual(read(release, [[payload]])["assets"]["t4t3z0r.db"]["id"], 21)
        for invalid in (
            [[payload, {**payload, "id": 22}]],
            [[payload, {**payload, "name": "other.db"}]],
            [[{**payload, "digest": None}]],
            [[{**payload, "state": "new"}]],
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                read(release, invalid)
        with self.assertRaisesRegex(ValueError, "release identity"):
            read({**release, "draft": True}, [[payload]])


@unittest.skipUnless(os.environ.get("PACKAGE_PIPELINE_NATIVE_TESTS") == "1",
                     "Native Arch qualification required")
class NativeOrderingTests(unittest.TestCase):
    def test_real_full_version_ordering(self):
        self.assertIsNotNone(shutil.which("vercmp"))
        for left, right, result in (
            ("2:1.0-1", "1:9.0-99", 1),
            ("1.0-1.10", "1.0-1.2", 1),
            ("1.0rc1-5", "1.0-1", -1),
            ("1.0-1", "1.0-1", 0),
            ("0:1.01-1", "1.1-1", 0),
            ("0.6.0.r40.g63ae30982cf2-1", "0.6.0.r39.gffffffffff-1", 1),
            ("20240203.110809.5046fc22.r985.g89e01990a-1",
             "20240203.110809.5046fc22.r984.gffffffffff-2", 1),
            ("5.6.0.custom.751bff55-2", "5.6.0.custom.23080f65-2", -1),
        ):
            with self.subTest(left=left, right=right):
                observed = compare_versions(left, right)
                print(f"W02-C vercmp {left} {right} => {observed}", flush=True)
                self.assertEqual(observed, result)

    def test_native_equality_and_lower_versions_fail_ordinary_eligibility(self):
        previous = family(package("broot", "1.1-2"))
        for version in ("1.1-2", "0:1.01-2", "1.1-1"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "advancement"):
                live.eligible("broot", previous, family(package("broot", version)), explicit=True)


@unittest.skipUnless(os.environ.get("PACKAGE_PIPELINE_NATIVE_TESTS") == "1",
                     "Native Arch qualification required")
class NativeLiveVerificationTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)
        for tool in ("gpg", "gpgconf", "bsdtar", "repo-add", "zstd", "setpriv", "setfacl"):
            self.assertIsNotNone(shutil.which(tool), tool)
        fixture = tempfile.TemporaryDirectory(prefix="w02-live-test.", dir="/var/lib")
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.assets = self.root / "assets"
        self.assets.mkdir(mode=0o700)
        keyring = self.root / "keyring"
        keyring.mkdir(mode=0o700)
        self.env = {**os.environ, "GNUPGHOME": str(keyring),
                    "GITHUB_WORKSPACE": str(self.root), "REPO_NAME": "t4t3z0r"}
        self.env.pop("ARCH_REPO_SIGNING_KEY", None)
        self.env.pop("ARCH_REPO_SIGNING_PASSPHRASE", None)
        self.addCleanup(self.run_command, "gpgconf", "--homedir", str(keyring), "--kill", "all")
        self.signer = self.generate_key("W02-C fixture signer")
        self.env["SIGNING_SUBKEY"] = self.signer
        key = self.root / "arch/keys" / live.KEY
        key.parent.mkdir(parents=True)
        key.write_text(self.run_command("gpg", "--armor", "--export", self.signer).stdout)
        self.payload = self.assets / "gameshell-1.0-1-any.pkg.tar.zst"
        self.build("1.0-1", "disposable payload")
        self.sign(self.payload)
        self.run_command(
            "bash", "-ec", 'source "$1"; generate_restricted_repository_databases t4t3z0r "$2" "$3"',
            "_", str(PIPELINE / "restricted-candidate-inspection.sh"),
            str(PIPELINE / "receive-repository-databases.py"), self.payload.name,
            cwd=self.assets,
        )
        for name in ("t4t3z0r.db", "t4t3z0r.files"):
            self.sign(self.assets / name)

    def run_command(self, *command, cwd=None, check=True):
        return subprocess.run(command, cwd=cwd or self.root, env=self.env, check=check,
                              text=True, capture_output=True, timeout=300)

    def generate_key(self, name):
        self.run_command("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                         "--quick-generate-key", name, "ed25519", "sign", "1d")
        lines = self.run_command("gpg", "--with-colons", "--list-keys", name).stdout.splitlines()
        return next(line.split(":")[9] for line in lines if line.startswith("fpr:"))

    def build(self, version, payload, pkgtype="pkg"):
        (self.root / ".PKGINFO").write_text(
            f"pkgname = gameshell\npkgbase = gameshell\npkgver = {version}\n"
            f"xdata = pkgtype={pkgtype}\n"
            "pkgdesc = Disposable game fixture\narch = any\nsize = 10\nlicense = MIT\n"
        )
        (self.root / "data").write_text(payload)
        self.run_command("bsdtar", "-c", "--zstd", "-f", str(self.payload), ".PKGINFO", "data")

    def sign(self, payload, signer=None):
        self.run_command(
            "gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "",
            "--local-user", signer or self.signer, "--detach-sign",
            "--output", str(payload) + ".sig", str(payload),
        )

    def verify(self, check=True):
        return self.run_command("bash", str(PIPELINE / "verify-live-repository.sh"),
                                str(self.assets), check=check)

    def test_valid_signed_database_and_candidate_metadata(self):
        records = json.loads(self.verify().stdout)
        self.assertEqual(records, [package("gameshell", "1.0-1", "any")])
        self.build("2:1.0-1", "retained full epoch")
        data = self.payload.read_bytes()
        record = {**asset(data, 10), "filename": self.payload.name}
        candidate = live.inspect_candidates(self.assets, [record])
        self.assertEqual(candidate["gameshell"]["version"], "2:1.0-1")
        live.eligible("gameshell", family(*records), candidate, explicit=False)

    def test_native_xdata_remote_projection(self):
        import importlib.util

        validator_path = PIPELINE / "validate-repository-databases.py"

        spec = importlib.util.spec_from_file_location(
            "remote_metadata_validator", validator_path
        )
        validator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(validator)

        for pkgtype in ("pkg", "debug", "split"):
            with self.subTest(pkgtype=pkgtype):
                self.build("1.0-1", "disposable payload", pkgtype=pkgtype)
                self.sign(self.payload)

                raw = self.run_command(
                    "bsdtar", "-xOf", str(self.payload), ".PKGINFO"
                ).stdout.encode()

                fields = validator.read_pkginfo(raw)

                self.assertEqual(
                    fields["xdata"], [f"pkgtype={pkgtype}"]
                )

                for name in (
                    "t4t3z0r.db",
                    "t4t3z0r.files",
                    "t4t3z0r.db.sig",
                    "t4t3z0r.files.sig",
                ):
                    (self.assets / name).unlink()

                self.run_command(
                    "bash", "-ec",
                    'source "$1"; generate_restricted_repository_databases t4t3z0r "$2" "$3"',
                    "_",
                    str(PIPELINE / "restricted-candidate-inspection.sh"),
                    str(PIPELINE / "receive-repository-databases.py"),
                    self.payload.name,
                    cwd=self.assets,
                )

                for name in ("t4t3z0r.db", "t4t3z0r.files"):
                    self.sign(self.assets / name)

                records = json.loads(self.verify().stdout)

                self.assertEqual(
                    records, [package("gameshell", "1.0-1", "any")]
                )

                desc = self.run_command(
                    "bsdtar", "-xOf",
                    str(self.assets / "t4t3z0r.db"),
                    "gameshell-1.0-1/desc",
                ).stdout

                self.assertNotIn("%XDATA%", desc)

    def test_missing_invalid_and_unauthorized_signatures(self):
        sig = Path(str(self.payload) + ".sig")
        sig.unlink()
        self.assertIn("Missing or unsafe live file", self.verify(check=False).stderr)
        sig.write_bytes(b"invalid")
        self.assertIn("Invalid or unauthorized live signature", self.verify(check=False).stderr)
        self.sign(self.payload, self.generate_key("W02-C unexpected signer"))
        self.assertIn("Invalid or unauthorized live signature", self.verify(check=False).stderr)
        self.sign(self.payload)
        (self.assets / "t4t3z0r.db.sig").write_bytes(b"invalid")
        self.assertIn("Invalid or unauthorized live signature: t4t3z0r.db",
                      self.verify(check=False).stderr)

    def test_signed_database_membership_version_and_digest_mismatch(self):
        self.build("1.0-1", "changed digest only")
        self.sign(self.payload)
        self.assertIn("database metadata mismatch", self.verify(check=False).stderr)
        self.build("1:1.0-1", "changed epoch")
        self.sign(self.payload)
        self.assertRegex(self.verify(check=False).stderr,
                         "Unexpected or duplicate database (directory|member)")
        self.payload.unlink()
        Path(str(self.payload) + ".sig").unlink()
        self.assertRegex(self.verify(check=False).stderr,
                         "Unexpected or duplicate database (directory|member)")


if __name__ == "__main__":
    unittest.main()
