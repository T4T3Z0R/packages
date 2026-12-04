"""Enforce the reviewed package transport composite action boundary."""

import copy
import hashlib
import shutil
import subprocess
import unittest
from pathlib import Path

from test_workflow_credentials import load_workflow


ROOT = Path(__file__).resolve().parents[2]
ACTION_ROOT = ROOT / "scripts/package-pipeline/actions"

UPLOAD_PIN = (
    "actions/upload-artifact@"
    "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
)
DOWNLOAD_PIN = (
    "actions/download-artifact@"
    "9000827ccba6bdab643e8b6fd33ac0654aef8333"
)

REVIEWED = {
    "upload-candidate":
        "748253d075279abda57ff648b9a306914e06b42b23d132221d7adf99b63fbe14",
    "receive-candidate":
        "4e2ed778873848c669174aad08541fcdcf1fea1da8aedec02fb3f8d5a31bbfa4",
}


def expression(value):
    return "${{ " + value + " }}"


def approved_content(name, payload):
    return (
        name in REVIEWED
        and hashlib.sha256(payload).hexdigest() == REVIEWED[name]
    )


def load_action(name):
    path = ACTION_ROOT / name / "action.yml"
    return load_workflow(path.read_text())


def verify_structure(name, document):
    producer = name == "upload-candidate"

    if name not in REVIEWED:
        raise ValueError("Unapproved composite name")

    expected_top = {"name", "description", "inputs", "runs"}

    if producer:
        expected_top.add("outputs")

    if set(document) != expected_top:
        raise ValueError("Unexpected action metadata")

    inputs = {"family", "version"}

    if not producer:
        inputs |= {
            "artifact_ids", "count",
            "manifest_sha256", "producer_attempt",
        }

    if set(document["inputs"]) != inputs:
        raise ValueError("Unexpected composite inputs")

    for item in document["inputs"].values():
        if (
            set(item) != {"description", "required"}
            or item["required"] is not True
        ):
            raise ValueError("Unexpected input definition")

    runs = document["runs"]

    if set(runs) != {"using", "steps"}:
        raise ValueError("Unexpected execution metadata")

    if runs["using"] != "composite":
        raise ValueError("Unapproved action runtime")

    steps = runs["steps"]

    names = (
        ["Prepare direct package transport"]
        + [
            f"Upload direct package slot {n}"
            for n in range(1, 7)
        ]
        + [
            "Upload direct transport manifest",
            "Bind exact direct artifact identities",
        ]
        if producer else [
            "Require exact direct artifact identities",
            "Download exact direct package artifacts",
            "Reconstruct verified publication candidate",
        ]
    )

    if [step.get("name") for step in steps] != names:
        raise ValueError("Unexpected execution sequence")

    for step in steps:
        if "run" in step:
            if set(step) - {
                "name", "id", "shell", "env", "run",
            }:
                raise ValueError("Unexpected shell step metadata")

            if step.get("shell") != "bash":
                raise ValueError("Unapproved shell")

            if "${{" in step["run"]:
                raise ValueError("Expression injected into shell")

            if "shellcheck disable=" in step["run"]:
                raise ValueError("Unapproved diagnostic suppression")

        elif "uses" in step:
            if set(step) - {
                "name", "id", "if", "uses", "with",
            }:
                raise ValueError("Unexpected dependency step metadata")

            if step["uses"] != (
                UPLOAD_PIN if producer else DOWNLOAD_PIN
            ):
                raise ValueError("Unapproved nested dependency")

        else:
            raise ValueError("Missing execution implementation")

    if producer:
        for n, step in enumerate(steps[1:7], 1):
            expected = {
                "archive": False,
                "path": (
                    "/tmp/w01-package-transport/package-direct/"
                    "${{ steps.transport-prepare.outputs.prefix }}"
                    f"-{n}.pkg.tar.zst"
                ),
                "if-no-files-found": "error",
                "retention-days": 7,
            }

            if step.get("with") != expected:
                raise ValueError("Unexpected slot upload options")

            if step.get("id") != f"transport-slot-{n}":
                raise ValueError("Unexpected slot identity")

            if step.get("if") != expression(
                "fromJSON(steps.transport-prepare.outputs.count)"
                f" >= {n}"
            ):
                raise ValueError("Unexpected slot upload condition")

        manifest = steps[7]

        if manifest.get("id") != "transport-manifest":
            raise ValueError("Unexpected manifest identity")

        if "if" in manifest:
            raise ValueError("Unexpected manifest condition")

        if manifest.get("with") != {
            "archive": False,
            "path": (
                "/tmp/w01-package-transport/package-direct/"
                "${{ steps.transport-prepare.outputs.prefix }}"
                "-manifest.json"
            ),
            "if-no-files-found": "error",
            "retention-days": 7,
        }:
            raise ValueError("Unexpected manifest upload options")

        expected_outputs = {
            "artifact_ids": "transport-bind.outputs.artifact_ids",
            "count": "transport-prepare.outputs.count",
            "manifest_sha256":
                "transport-prepare.outputs.manifest_sha256",
            "producer_attempt":
                "transport-prepare.outputs.producer_attempt",
            "transport_version":
                "transport-prepare.outputs.transport_version",
        }

        if {
            key: value["value"]
            for key, value in document["outputs"].items()
        } != {
            key: expression(f"steps.{value}")
            for key, value in expected_outputs.items()
        }:
            raise ValueError("Unexpected producer output bindings")

    else:
        download = steps[1]

        if "if" in download:
            raise ValueError("Unexpected download condition")

        if download.get("with") != {
            "artifact-ids": expression("inputs.artifact_ids"),
            "path": "/tmp/w01-package-transport/package-direct",
            "merge-multiple": True,
            "skip-decompress": True,
            "digest-mismatch": "error",
        }:
            raise ValueError("Unexpected download options")


    private_root = "/tmp/w01-package-transport"

    setup = steps[0]["run"]
    lines = [line.strip() for line in setup.splitlines()]

    guards = (
        "test ! -L /tmp",
        "test -d /tmp",
        """test "$(stat -c '%u' /tmp)" = 0""",
        "test -k /tmp",
        f"mkdir -m 700 -- {private_root}",
        f"""test "$(stat -c '%u:%a' {private_root})" = "$(id -u):700" """.strip(),
    )

    for guard in guards:
        if lines.count(guard) != 1:
            raise ValueError("Invalid private directory guard")

    positions = [lines.index(guard) for guard in guards]

    if positions != sorted(positions):
        raise ValueError("Invalid private directory guard order")

    for step in steps:
        program = step.get("run", "")

        if "RUNNER_TEMP" in program or "runner.temp" in program:
            raise ValueError("Runner-owned transport directory")

    if producer:
        expected = (
            f'--destination "{private_root}/package-direct"'
        )

        if lines.count(expected) != 1:
            raise ValueError("Invalid private producer destination")

    else:
        for guard in (
            f"mkdir -m 700 -- {private_root}/package-direct",
            f"test ! -e {private_root}/validated",
            f"test ! -L {private_root}/validated",
        ):
            if lines.count(guard) != 1:
                raise ValueError("Invalid private receiver guard")

        reconstruction = [
            line.strip()
            for line in steps[2]["run"].splitlines()
        ]

        for argument in (
            f'--source "{private_root}/package-direct"',
            f"--destination {private_root}/validated",
        ):
            matches = [
                line.rstrip().removesuffix("\\").rstrip()
                for line in reconstruction
            ]

            if matches.count(argument) != 1:
                raise ValueError("Invalid private reconstruction path")

class CompositeTransportPolicyTests(unittest.TestCase):
    def test_exact_reviewed_inventory(self):
        self.assertFalse(ACTION_ROOT.is_symlink())

        self.assertEqual(
            {path.name for path in ACTION_ROOT.iterdir()},
            set(REVIEWED),
        )

        for name in REVIEWED:
            with self.subTest(action=name):
                directory = ACTION_ROOT / name
                self.assertTrue(directory.is_dir())
                self.assertFalse(directory.is_symlink())

                self.assertEqual(
                    {path.name for path in directory.iterdir()},
                    {"action.yml"},
                )

                path = directory / "action.yml"

                self.assertTrue(path.is_file())
                self.assertFalse(path.is_symlink())

                self.assertTrue(
                    approved_content(name, path.read_bytes())
                )

    def test_exact_reviewed_content_rejects_modifications(self):
        for name in REVIEWED:
            payload = (
                ACTION_ROOT / name / "action.yml"
            ).read_bytes()

            self.assertTrue(approved_content(name, payload))
            self.assertFalse(
                approved_content(name, payload + b"\n# changed\n")
            )
            self.assertFalse(
                approved_content("unreviewed", payload)
            )

    def test_reviewed_composite_structure(self):
        for name in REVIEWED:
            with self.subTest(action=name):
                verify_structure(name, load_action(name))

    def test_unapproved_nested_dependencies_rejected(self):
        for dependency in (
            "actions/upload-artifact@main",
            "actions/upload-artifact@v7",
            "actions/upload-artifact@" + "a" * 40,
            "./scripts/package-pipeline/actions/receive-candidate",
            "docker://archlinux:latest",
            "other/unknown@" + "a" * 40,
        ):
            with self.subTest(dependency=dependency):
                document = load_action("upload-candidate")
                document["runs"]["steps"][1]["uses"] = dependency

                with self.assertRaises(ValueError):
                    verify_structure("upload-candidate", document)

    def test_unsafe_producer_mutations_rejected(self):
        mutations = (
            (1, "with", {"archive": True}),
            (1, "if", "${{ always() }}"),
            (1, "continue-on-error", True),
            (6, "id", "transport-slot-1"),
            (7, "if", "${{ false }}"),
            (8, "if", "${{ always() }}"),
            (0, "shell", "sh"),
        )

        for index, key, value in mutations:
            with self.subTest(index=index, field=key):
                document = load_action("upload-candidate")
                document["runs"]["steps"][index][key] = value

                with self.assertRaises(ValueError):
                    verify_structure("upload-candidate", document)

    def test_unsafe_consumer_mutations_rejected(self):
        mutations = (
            ("artifact-ids", "123456"),
            ("skip-decompress", False),
            ("merge-multiple", False),
            ("digest-mismatch", "warn"),
            ("path", "/tmp/unapproved"),
            ("pattern", "*"),
            ("github-token", "${{ github.token }}"),
        )

        for key, value in mutations:
            with self.subTest(field=key):
                document = load_action("receive-candidate")
                document["runs"]["steps"][1]["with"][key] = value

                with self.assertRaises(ValueError):
                    verify_structure("receive-candidate", document)

    def test_added_or_reordered_steps_rejected(self):
        original = load_action("receive-candidate")

        for mode in ("added", "reordered", "removed"):
            with self.subTest(mode=mode):
                document = copy.deepcopy(original)
                steps = document["runs"]["steps"]

                if mode == "added":
                    steps.append({
                        "name": "Unexpected execution",
                        "shell": "bash",
                        "run": "true",
                    })
                elif mode == "reordered":
                    steps[0], steps[1] = steps[1], steps[0]
                else:
                    steps.pop(0)

                with self.assertRaises(ValueError):
                    verify_structure("receive-candidate", document)

    def test_output_binding_mutation_rejected(self):
        document = load_action("upload-candidate")

        document["outputs"]["artifact_ids"]["value"] = "123456"

        with self.assertRaises(ValueError):
            verify_structure("upload-candidate", document)

    def test_private_directory_guard_mutations_rejected(self):
        for name in REVIEWED:
            for old, new in (
                ("test ! -L /tmp\n", "true\n"),
                ("test -k /tmp\n", "true\n"),
                (
                    "mkdir -m 700 -- /tmp/w01-package-transport",
                    "mkdir -p -m 700 -- /tmp/w01-package-transport",
                ),
                (
                    "mkdir -m 700 -- /tmp/w01-package-transport",
                    "mkdir -m 777 -- /tmp/w01-package-transport",
                ),
            ):
                with self.subTest(action=name, guard=old):
                    document = load_action(name)
                    step = document["runs"]["steps"][0]

                    self.assertIn(old, step["run"])
                    step["run"] = step["run"].replace(old, new, 1)

                    with self.assertRaises(ValueError):
                        verify_structure(name, document)

    def test_runner_owned_transport_paths_rejected(self):
        for name, index, old, new in (
            (
                "upload-candidate",
                0,
                "--destination /tmp/w01-package-transport",
                "--destination /tmp/unapproved",
            ),
            (
                "receive-candidate",
                2,
                "--destination /tmp/w01-package-transport/validated",
                "--destination validated",
            ),
        ):
            with self.subTest(action=name):
                document = load_action(name)
                step = document["runs"]["steps"][index]

                if name == "upload-candidate":
                    old = '--destination "/tmp/w01-package-transport'
                    new = '--destination "$RUNNER_TEMP'

                self.assertIn(old, step["run"])
                step["run"] = step["run"].replace(old, new, 1)

                with self.assertRaises(ValueError):
                    verify_structure(name, document)

    def test_all_composite_shell_programs(self):
        for tool in ("bash", "shellcheck"):
            self.assertIsNotNone(
                shutil.which(tool),
                f"Missing qualification executable: {tool}",
            )

        count = 0

        for name in REVIEWED:
            for step in load_action(name)["runs"]["steps"]:
                if "run" not in step:
                    continue

                with self.subTest(action=name, step=step["name"]):
                    for command in (
                        ["bash", "-n"],
                        ["shellcheck", "--shell=bash", "-"],
                    ):
                        result = subprocess.run(
                            command,
                            input=step["run"],
                            capture_output=True,
                            text=True,
                        )

                        self.assertEqual(
                            result.returncode,
                            0,
                            result.stdout + result.stderr,
                        )

                    count += 1

        self.assertEqual(count, 4)


if __name__ == "__main__":
    unittest.main()
