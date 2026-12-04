#!/usr/bin/env python3

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(ROOT / "scripts/package-pipeline"),
)

import package_transport as transport

from package_release_contract import (
    OUTPUT_CONTRACTS,
)


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

        self.root = Path(self.temporary.name)
        self.candidate = self.root / "candidate"
        self.evidence = self.root / "evidence"
        self.direct = self.root / "direct"
        self.validated = self.root / "validated"

        self.candidate.mkdir(mode=0o700)
        self.evidence.mkdir(mode=0o700)

        self.arguments = {
            "family": "thunar",
            "version": "4.20.10-1",
            "run": "123456",
            "attempt": "1",
        }

    def fixture(self, names, *, ordering=True):
        contract = OUTPUT_CONTRACTS[
            self.arguments["family"]
        ]

        filenames = [
            transport.validate_identity_values(
                name,
                self.arguments["version"],
                contract.architecture,
            )
            for name in names
        ]

        checksums = []

        for filename in filenames:
            data = filename.encode("ascii") * 16

            (self.candidate / filename).write_bytes(data)

            checksums.append(
                hashlib.sha256(data).hexdigest()
                + "  "
                + filename
                + "\n"
            )

        (
            self.evidence / "package-SHA256SUMS"
        ).write_text("".join(checksums))

        if ordering:
            (
                self.evidence / "package-names.txt"
            ).write_text("\n".join(filenames) + "\n")

        return filenames

    def prepare(self):
        return transport.prepare(
            self.candidate,
            self.evidence,
            self.direct,
            **self.arguments,
        )

    def receive(self, receipt):
        return transport.receive(
            self.direct,
            self.validated,
            manifest_sha256=receipt["sha256"],
            **self.arguments,
        )

    def valid_roundtrip(self, names, ordering=True):
        filenames = self.fixture(
            names, ordering=ordering
        )

        receipt = self.prepare()
        self.receive(receipt)

        self.assertEqual(
            {
                path.name
                for path in (
                    self.validated / "candidate"
                ).iterdir()
            },
            set(filenames),
        )

        self.assertEqual(
            (
                self.validated
                / "evidence/package-names.txt"
            ).read_text(),
            "\n".join(filenames) + "\n",
        )

        for filename in filenames:
            self.assertEqual(
                (
                    self.validated
                    / "candidate"
                    / filename
                ).read_bytes(),
                (
                    self.candidate / filename
                ).read_bytes(),
            )

    def test_single_package(self):
        self.valid_roundtrip(["thunar"])

    def test_optional_debug(self):
        self.valid_roundtrip(
            ["thunar", "thunar-debug"]
        )

    def test_maximum_split_package_family(self):
        self.arguments["family"] = "syncthing"

        contract = OUTPUT_CONTRACTS["syncthing"]

        self.valid_roundtrip(
            list(contract.required + contract.optional)
        )

    def test_generated_single_output(self):
        self.arguments["family"] = "gameshell"

        self.valid_roundtrip(
            ["gameshell"], ordering=False
        )

    def test_missing_split_ordering(self):
        self.fixture(["thunar"], ordering=False)

        with self.assertRaises(ValueError):
            self.prepare()

    def test_unexpected_candidate(self):
        self.fixture(["thunar"])
        (self.candidate / "extra").write_bytes(b"x")

        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_required_package(self):
        self.arguments["family"] = "wezterm"
        self.fixture(["wezterm"])

        with self.assertRaises(ValueError):
            self.prepare()

    def test_producer_checksum_mismatch(self):
        filenames = self.fixture(["thunar"])

        (
            self.candidate / filenames[0]
        ).write_bytes(b"modified")

        with self.assertRaises(ValueError):
            self.prepare()

        self.assertFalse(self.direct.exists())

    def test_untrusted_prepare_parent_rejected(self):
        self.fixture(["thunar"])
        self.direct.parent.chmod(0o777)

        with self.assertRaises(ValueError):
            self.prepare()

        self.assertFalse(self.direct.exists())

    def test_transport_outputs_are_private(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        package = self.direct / receipt["manifest"]["files"][0]["transport"]
        manifest = self.direct / (
            transport.transport_prefix(
                self.arguments["family"],
                self.arguments["run"],
                self.arguments["attempt"],
            )
            + "-manifest.json"
        )
        self.assertEqual(package.stat().st_mode & 0o777, 0o600)
        self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)

    def test_unexpected_received_file(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        (self.direct / "unrelated").write_bytes(b"x")

        with self.assertRaises(ValueError):
            self.receive(receipt)

        self.assertFalse(self.validated.exists())

    def test_missing_received_file(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        record = receipt["manifest"]["files"][0]

        (self.direct / record["transport"]).unlink()

        with self.assertRaises(ValueError):
            self.receive(receipt)

    def test_consumer_checksum_mismatch(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        record = receipt["manifest"]["files"][0]

        path = self.direct / record["transport"]
        path.write_bytes(b"x" * record["size"])

        with self.assertRaises(ValueError):
            self.receive(receipt)

        self.assertFalse(self.validated.exists())

    def test_consumer_size_mismatch(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        record = receipt["manifest"]["files"][0]

        path = self.direct / record["transport"]
        path.write_bytes(b"x")

        with self.assertRaises(ValueError):
            self.receive(receipt)

    def test_symlink_rejected(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        record = receipt["manifest"]["files"][0]

        path = self.direct / record["transport"]
        path.unlink()
        path.symlink_to(
            self.candidate / record["filename"]
        )

        with self.assertRaises((ValueError, OSError)):
            self.receive(receipt)

        self.assertFalse(self.validated.exists())

    def test_hardlink_rejected(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        record = receipt["manifest"]["files"][0]

        os.link(
            self.direct / record["transport"],
            self.root / "other-link",
        )

        with self.assertRaises(ValueError):
            self.receive(receipt)

    def test_existing_destination_preserved(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        self.validated.mkdir()
        marker = self.validated / "marker"
        marker.write_bytes(b"preserve")

        with self.assertRaises(FileExistsError):
            self.receive(receipt)

        self.assertEqual(
            marker.read_bytes(),
            b"preserve",
        )

    def test_untrusted_receive_parent_rejected(self):
        self.fixture(["thunar"])
        receipt = self.prepare()
        self.validated.parent.chmod(0o777)

        with self.assertRaises(ValueError):
            self.receive(receipt)

        self.assertFalse(self.validated.exists())

    def test_wrong_manifest_digest(self):
        self.fixture(["thunar"])
        receipt = self.prepare()
        receipt["sha256"] = "0" * 64

        with self.assertRaises(ValueError):
            self.receive(receipt)

    def test_attempt_mismatch(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        self.arguments["attempt"] = "2"

        with self.assertRaises((ValueError, OSError)):
            self.receive(receipt)

    def test_duplicate_manifest_key(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        data = transport.encode_manifest(
            receipt["manifest"]
        )

        data = data.replace(
            b'"schema":1',
            b'"schema":1,"schema":1',
        )

        with self.assertRaises(ValueError):
            transport.parse_manifest(
                data,
                **self.arguments,
            )

    def test_manifest_path_traversal(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        manifest = receipt["manifest"]
        manifest["files"][0]["filename"] = "../escape"

        with self.assertRaises(ValueError):
            transport.parse_manifest(
                transport.encode_manifest(manifest),
                **self.arguments,
            )

    def test_duplicate_package_record(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        manifest = receipt["manifest"]
        second = dict(manifest["files"][0])

        prefix = transport.transport_prefix(
            "thunar", "123456", "1"
        )

        second["transport"] = (
            prefix + "-2.pkg.tar.zst"
        )

        manifest["files"].append(second)

        with self.assertRaises(ValueError):
            transport.parse_manifest(
                transport.encode_manifest(manifest),
                **self.arguments,
            )

    def test_boolean_size_rejected(self):
        self.fixture(["thunar"])
        receipt = self.prepare()

        manifest = receipt["manifest"]
        manifest["files"][0]["size"] = True

        with self.assertRaises(ValueError):
            transport.parse_manifest(
                transport.encode_manifest(manifest),
                **self.arguments,
            )

    def test_oversized_manifest(self):
        with self.assertRaises(ValueError):
            transport.parse_manifest(
                b"x" * (
                    transport.MAX_MANIFEST_BYTES + 1
                ),
                **self.arguments,
            )


class ArtifactIdentityTests(unittest.TestCase):
    def test_single_output(self):
        self.assertEqual(
            transport.bind_artifacts(
                1,
                ["101", "", "", "", "", ""],
                "201",
            ),
            "101,201",
        )

    def test_six_outputs(self):
        self.assertEqual(
            transport.bind_artifacts(
                6,
                ["101", "102", "103",
                 "104", "105", "106"],
                "201",
            ),
            "101,102,103,104,105,106,201",
        )

    def test_missing_occupied_slot(self):
        with self.assertRaises(ValueError):
            transport.bind_artifacts(
                2,
                ["101", "", "", "", "", ""],
                "201",
            )

    def test_unexpected_unused_slot(self):
        with self.assertRaises(ValueError):
            transport.bind_artifacts(
                1,
                ["101", "102", "", "", "", ""],
                "201",
            )

    def test_duplicate_package_identity(self):
        with self.assertRaises(ValueError):
            transport.bind_artifacts(
                2,
                ["101", "101", "", "", "", ""],
                "201",
            )

    def test_manifest_identity_collision(self):
        with self.assertRaises(ValueError):
            transport.bind_artifacts(
                1,
                ["101", "", "", "", "", ""],
                "101",
            )

    def test_missing_manifest(self):
        with self.assertRaises(ValueError):
            transport.bind_artifacts(
                1,
                ["101", "", "", "", "", ""],
                "",
            )

    def test_invalid_identity(self):
        for identity in (
            "0", "-1", "01", "1,2",
            "1\n2", "1 2", "abc",
        ):
            with self.subTest(identity=identity):
                with self.assertRaises(ValueError):
                    transport.bind_artifacts(
                        1,
                        [identity, "", "", "", "", ""],
                        "201",
                    )

    def test_invalid_count(self):
        for count in (0, 7, True, "1"):
            with self.subTest(count=count):
                with self.assertRaises(ValueError):
                    transport.bind_artifacts(
                        count,
                        ["101", "", "", "", "", ""],
                        "201",
                    )

    def test_invalid_slot_inventory(self):
        with self.assertRaises(ValueError):
            transport.bind_artifacts(
                1,
                ["101"],
                "201",
            )

    def test_verify_exact_identity_list(self):
        self.assertEqual(
            transport.verify_artifact_ids(
                "101,201", 1
            ),
            ["101", "201"],
        )

    def test_verify_rejects_invalid_lists(self):
        for value in (
            "101",
            "101,201,301",
            "101,101",
            "101,",
            "101, 201",
            "101,0201",
            "101,201\n",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    transport.verify_artifact_ids(
                        value, 1
                    )

    def test_workflow_output_injection(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "outputs"

            with patch.dict(
                os.environ,
                {"GITHUB_OUTPUT": str(output)},
            ):
                with self.assertRaises(ValueError):
                    transport.emit_outputs({
                        "count": "1\nother=bad",
                    })

                self.assertFalse(output.exists())

    def test_workflow_output_records(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "outputs"

            with patch.dict(
                os.environ,
                {"GITHUB_OUTPUT": str(output)},
            ):
                transport.emit_outputs({
                    "count": "2",
                    "artifact_ids": "101,102,201",
                })

            self.assertEqual(
                output.read_text(),
                "count=2\nartifact_ids=101,102,201\n",
            )


class TransportCLITests(TransportTests):
    def invoke(self, command, *arguments, success=True):
        import subprocess

        output = self.root / "github-output"
        output.write_text("")

        environment = dict(os.environ)
        environment["GITHUB_OUTPUT"] = str(output)

        helper = (
            ROOT
            / "scripts/package-pipeline"
            / "package_transport.py"
        )

        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(helper),
                command,
                *arguments,
            ],
            env=environment,
            text=True,
            capture_output=True,
        )

        if success:
            self.assertEqual(
                result.returncode,
                0,
                result.stderr,
            )
        else:
            self.assertNotEqual(
                result.returncode,
                0,
                result.stdout,
            )

        return dict(
            line.split("=", 1)
            for line in output.read_text().splitlines()
        )

    def common_arguments(self):
        return [
            "--family", self.arguments["family"],
            "--version", self.arguments["version"],
            "--run", self.arguments["run"],
            "--attempt", self.arguments["attempt"],
        ]

    def prepare_cli(self):
        return self.invoke(
            "prepare",
            *self.common_arguments(),
            "--candidate", str(self.candidate),
            "--evidence", str(self.evidence),
            "--destination", str(self.direct),
        )

    def test_cli_roundtrip_and_prior_attempt(self):
        self.fixture(
            ["thunar", "thunar-debug"]
        )

        outputs = self.prepare_cli()

        self.assertEqual(outputs["count"], "2")

        self.assertEqual(
            outputs["producer_attempt"], "1"
        )

        self.assertEqual(
            outputs["prefix"],
            "transport-thunar-123456-1",
        )

        bound = self.invoke(
            "bind",
            "--count", "2",
            "--slot-1", "101",
            "--slot-2", "102",
            "--manifest-id", "201",
        )

        from unittest.mock import patch

        with patch.dict(
            os.environ,
            {"GITHUB_RUN_ATTEMPT": "2"},
        ):
            self.invoke(
                "receive",
                *self.common_arguments(),
                "--source", str(self.direct),
                "--destination", str(self.validated),
                "--manifest-sha256",
                outputs["manifest_sha256"],
                "--count", "2",
                "--artifact-ids",
                bound["artifact_ids"],
            )

        self.assertEqual(
            (
                self.validated
                / "evidence/package-names.txt"
            ).read_text(),
            (
                self.evidence
                / "package-names.txt"
            ).read_text(),
        )

    def test_cli_manifest_count_mismatch(self):
        self.fixture(["thunar"])

        outputs = self.prepare_cli()

        self.invoke(
            "receive",
            *self.common_arguments(),
            "--source", str(self.direct),
            "--destination", str(self.validated),
            "--manifest-sha256",
            outputs["manifest_sha256"],
            "--count", "2",
            "--artifact-ids", "101,102,201",
            success=False,
        )

        self.assertFalse(self.validated.exists())

    def test_cli_missing_artifact_identity(self):
        self.fixture(["thunar"])

        outputs = self.prepare_cli()

        self.invoke(
            "receive",
            *self.common_arguments(),
            "--source", str(self.direct),
            "--destination", str(self.validated),
            "--manifest-sha256",
            outputs["manifest_sha256"],
            "--count", "1",
            "--artifact-ids", "",
            success=False,
        )

        self.assertFalse(self.validated.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
