"""Validate exact package transport composite invocation contracts."""

import copy
import re
import unittest
from pathlib import Path

from test_workflow_credentials import load_workflow


ROOT = Path(__file__).resolve().parents[2]

ACTION_ROOT = "./scripts/package-pipeline/actions/"
UPLOAD = ACTION_ROOT + "upload-candidate"
RECEIVE = ACTION_ROOT + "receive-candidate"

FAMILIES = {
    "publish-broot.yml": "broot",
    "publish-engrampa.yml": "engrampa",
    "publish-gameshell.yml": "gameshell",
    "publish-ghostty.yml": "ghostty",
    "publish-keepassxc.yml": "keepassxc",
    "publish-moonlight-qt.yml": "moonlight-qt",
    "publish-mousepad.yml": "mousepad",
    "publish-noctalia-custom.yml": "noctalia-custom",
    "publish-noctalia-greeter.yml": "noctalia-greeter-t4t3z0r",
    "publish-syncthing.yml": "syncthing",
    "publish-thunar.yml": "thunar",
    "publish-wezterm.yml": "wezterm",
    "publish-yazi.yml": "yazi",
}


def expression(value):
    return "${{ " + value + " }}"


SPECIAL_VERSIONS = {
    "publish-gameshell.yml": (
        "${{ needs.detect.outputs.pkgver }}-"
        "${{ needs.detect.outputs.pkgrel }}"
    ),
    "publish-noctalia-custom.yml": "${{ env.PKGVER }}-2",
    "publish-noctalia-greeter.yml": "${{ env.PKGVER }}-1",
}

VERSION = expression(
    "steps.direct-transport-version.outputs.version"
)

VERSION_STEP = {
    "name": "Resolve direct transport version",
    "id": "direct-transport-version",
    "shell": "bash",
    "run": (
        "set -euo pipefail\n"
        'echo "version=$PKGVER-$PKGREL" >> "$GITHUB_OUTPUT"\n'
    ),
}

OUTPUT_NAMES = {
    "transport_ids": "artifact_ids",
    "transport_count": "count",
    "transport_digest": "manifest_sha256",
    "transport_attempt": "producer_attempt",
    "transport_version": "transport_version",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def expected_upload(filename):
    return {
        "name": "Upload verified package candidate",
        "id": "direct-transport",
        "uses": UPLOAD,
        "with": {
            "family": FAMILIES[filename],
            "version": SPECIAL_VERSIONS.get(filename, VERSION),
        },
    }


def expected_receive(filename):
    return {
        "name": "Receive verified package candidate",
        "uses": RECEIVE,
        "with": {
            "family": FAMILIES[filename],
            "version": expression(
                "needs.validate.outputs.transport_version"
            ),
            "artifact_ids": expression(
                "needs.validate.outputs.transport_ids"
            ),
            "count": expression(
                "needs.validate.outputs.transport_count"
            ),
            "manifest_sha256": expression(
                "needs.validate.outputs.transport_digest"
            ),
            "producer_attempt": expression(
                "needs.validate.outputs.transport_attempt"
            ),
        },
    }


def verify_gameshell_runtime(document, receive_index):
    """Require the isolated consumer of the exact validated candidate."""

    jobs = document["jobs"]
    runtime = jobs["runtime-smoke"]

    require(
        set(runtime) == {
            "name", "needs", "if", "runs-on",
            "timeout-minutes", "permissions",
            "defaults", "steps",
        },
        "Unexpected runtime job configuration",
    )

    require(
        runtime["needs"] == ["detect", "validate"],
        "Invalid runtime dependencies",
    )

    require(
        runtime["if"] == jobs["validate"]["if"]
        == "needs.detect.outputs.update == 'true'",
        "Invalid runtime guard",
    )

    require(
        runtime["runs-on"] == "ubuntu-latest",
        "Runtime must use a disposable hosted runner",
    )

    require(
        runtime["permissions"] == {"contents": "read"},
        "Unexpected runtime credential authority",
    )

    require(
        runtime["timeout-minutes"] == 15,
        "Invalid runtime time limit",
    )

    require(
        runtime["defaults"] == {"run": {"shell": "bash"}},
        "Unexpected runtime shell configuration",
    )

    steps = runtime["steps"]

    require(
        len(steps) == 3 and receive_index == 1,
        "Invalid runtime step ordering",
    )

    checkout, receive, execute = steps

    require(
        checkout == {
            "name": "Checkout package infrastructure",
            "uses": (
                "actions/checkout@"
                "3d3c42e5aac5ba805825da76410c181273ba90b1"
            ),
            "with": {
                "persist-credentials": False,
                "ref": expression("github.sha"),
            },
        },
        "Invalid runtime infrastructure checkout",
    )

    require(
        receive == expected_receive("publish-gameshell.yml"),
        "Invalid runtime candidate transport binding",
    )

    require(
        set(execute) == {"name", "env", "run"},
        "Runtime execution may be bypassed",
    )

    require(
        execute["name"]
        == "Install and smoke-test exact unsigned candidate",
        "Invalid runtime execution step",
    )

    require(
        execute["env"] == {
            "EXPECTED_PACKAGE":
                expression("needs.detect.outputs.package_file"),
        },
        "Unexpected runtime environment",
    )

    program = execute["run"]

    require(
        isinstance(program, str),
        "Missing runtime shell program",
    )

    for marker in (
        "set -euo pipefail",
        "docker build",
        "docker run",
        "docker.io/archlinux/archlinux@sha256:"
        "b7a32ec7d45aec1ff470ab93f5f8d886de774e718a452957fbb99a457cc9178c",
        "--network none",
        "--security-opt no-new-privileges=true",
        "--cap-drop ALL",
        "--pids-limit 256",
        "--memory 1g",
        "--cpus 2",
        "dst=/candidate-input,readonly",
        "--noscriptlet",
        "--clear-groups",
        "--bounding-set=-all",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--no-new-privs",
        "bash /candidate-input/smoke-test.sh",
        "sha256sum --strict -c ../evidence/package-SHA256SUMS",
        '--hookdir /run/w01-disabled-hooks',
        '/usr/share/libalpm/hooks/*.hook',
        '/etc/pacman.d/hooks/*.hook',
        'ln -sfn /dev/null',
        '"/run/w01-disabled-hooks/${hook##*/}"',
        'mkdir -m 0755 "$scratch/input"',
        '--cap-add SETPCAP',
        '--log-driver none',
        '</dev/null >/dev/null 2>&1',
        'test "$inventory" = "$EXPECTED_PACKAGE"',
    ):
        require(
            marker in program,
            f"Missing runtime boundary: {marker}",
        )

    for marker in (
        "--privileged",
        "--network host",
        "--pid host",
        "/var/run/docker.sock",
        "secrets.",
        "github.token",
        "continue-on-error",
    ):
        require(
            marker not in program,
            f"Unexpected runtime authority: {marker}",
        )

    for name, expected in (
        (
            "approval-ready",
            ["detect", "validate", "runtime-smoke"],
        ),
        (
            "publish",
            [
                "detect", "validate",
                "approval-ready", "runtime-smoke",
            ],
        ),
    ):
        job = jobs[name]

        require(
            job["needs"] == expected,
            f"Missing mandatory runtime dependency: {name}",
        )

        require(
            "continue-on-error" not in job,
            f"Downstream failure suppression: {name}",
        )

        require(
            not re.search(
                r"\b(always|failure|cancelled)\s*\(",
                job["if"],
            ),
            f"Downstream runtime gate bypass: {name}",
        )


def verify_callers(filename, document):
    require(filename in FAMILIES, "Unregistered publisher")

    jobs = document["jobs"]

    require("validate" in jobs, "Missing validation job")
    require("publish" in jobs, "Missing publication job")

    validate = jobs["validate"]
    publish = jobs["publish"]

    uploads = []
    receivers = []
    runtime_receivers = []

    for job_name, job in jobs.items():
        for index, step in enumerate(job.get("steps", [])):
            action = step.get("uses")

            if action == UPLOAD:
                require(
                    job_name == "validate",
                    "Upload outside validation job",
                )
                require(
                    step == expected_upload(filename),
                    "Invalid upload invocation",
                )
                uploads.append(index)

            elif action == RECEIVE:
                require(
                    job_name == "publish"
                    or (
                        filename == "publish-gameshell.yml"
                        and job_name == "runtime-smoke"
                    ),
                    "Receive outside authorized consumer job",
                )
                require(
                    step == expected_receive(filename),
                    "Invalid receive invocation",
                )
                if job_name == "publish":
                    receivers.append(index)
                else:
                    runtime_receivers.append(index)

            elif isinstance(action, str) and action.startswith("./"):
                raise ValueError("Unapproved local action")

    require(len(uploads) == 1, "Invalid upload cardinality")
    require(len(receivers) == 1, "Invalid receiver cardinality")

    if filename == "publish-gameshell.yml":
        require(
            len(runtime_receivers) == 1,
            "Invalid GameShell runtime receiver cardinality",
        )
        verify_gameshell_runtime(
            document, runtime_receivers[0]
        )
    else:
        require(
            not runtime_receivers,
            "Unexpected runtime receiver",
        )
        require(
            "runtime-smoke" not in jobs,
            "Unexpected runtime job",
        )

    producer_steps = validate["steps"]
    consumer_steps = publish["steps"]

    upload_index = uploads[0]
    receive_index = receivers[0]

    for key, output in OUTPUT_NAMES.items():
        require(
            validate.get("outputs", {}).get(key)
            == expression(f"steps.direct-transport.outputs.{output}"),
            f"Invalid producer output: {key}",
        )

    version_steps = [
        (index, step)
        for index, step in enumerate(producer_steps)
        if step.get("id") == "direct-transport-version"
    ]

    if filename in SPECIAL_VERSIONS:
        require(
            not version_steps,
            "Unexpected ordinary version resolver",
        )
    else:
        require(
            version_steps == [(upload_index - 1, VERSION_STEP)],
            "Invalid ordinary version resolver",
        )

    verify_steps = [
        (index, step)
        for index, step in enumerate(consumer_steps)
        if step.get("name") == "Verify validated candidate"
    ]

    require(
        len(verify_steps) == 1,
        "Invalid independent candidate verification cardinality",
    )

    verify_index, verify = verify_steps[0]

    require(
        receive_index < verify_index,
        "Candidate verification precedes reception",
    )

    require(
        "if" not in verify and "continue-on-error" not in verify,
        "Candidate verification may be bypassed",
    )

    program = verify.get("run", "")
    private = "/tmp/w01-package-transport/validated/"

    require(
        private + "candidate/" in program,
        "Missing private candidate consumption",
    )

    require(
        private + "evidence/package-SHA256SUMS" in program,
        "Missing private checksum evidence",
    )

    require(
        "validated/" not in program.replace(private, ""),
        "Obsolete candidate path",
    )

    for steps, invocation_index in (
        (producer_steps, upload_index),
        (consumer_steps, receive_index),
    ):
        prior = steps[:invocation_index]

        require(
            any(
                isinstance(step.get("uses"), str)
                and step["uses"].startswith("actions/checkout@")
                for step in prior
            ),
            "Composite invoked before repository checkout",
        )

    require(
        not any(
            str(step.get("uses", "")).startswith(
                "actions/download-artifact@"
            )
            for step in consumer_steps
        ),
        "Additional publication artifact downloader",
    )

    require(
        not any(
            step.get("with", {}).get("archive") is False
            for step in producer_steps
        ),
        "Unexpected additional raw artifact producer",
    )


class CompositeCallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = ROOT / ".github/workflows"

        cls.documents = {
            name: load_workflow((directory / name).read_text())
            for name in FAMILIES
        }

    def test_all_publishers(self):
        self.assertEqual(len(self.documents), 13)

        for name, document in self.documents.items():
            with self.subTest(workflow=name):
                verify_callers(name, document)

    def test_gameshell_runtime_mutations_rejected(self):
        name = "publish-gameshell.yml"

        verify_callers(name, self.documents[name])

        mutations = (
            "missing-runtime",
            "missing-runtime-receiver",
            "duplicate-runtime-receiver",
            "missing-publication-receiver",
            "wrong-runtime-artifact-ids",
            "wrong-runtime-digest",
            "wrong-runtime-attempt",
            "wrong-runtime-count",
            "wrong-runtime-version",
            "wrong-runtime-family",
            "runtime-write-permission",
            "runtime-environment",
            "runtime-continue-on-error",
            "runtime-conditional-execution",
            "runtime-ignored-execution-failure",
            "runtime-receiver-before-checkout",
            "runtime-additional-downloader",
            "runtime-checkout-credentials",
            "runtime-checkout-mutable-ref",
            "runtime-network-enabled",
            "runtime-writable-input",
            "runtime-privileged",
            "runtime-extra-step",
            "runtime-missing-validation-dependency",
            "approval-missing-runtime-dependency",
            "publication-missing-runtime-dependency",
            "publication-unconditional",
        )

        for mutation in mutations:
            with self.subTest(mutation=mutation):
                document = copy.deepcopy(self.documents[name])
                jobs = document["jobs"]

                runtime = jobs["runtime-smoke"]
                steps = runtime["steps"]
                checkout, receive, execute = steps

                if mutation == "missing-runtime":
                    del jobs["runtime-smoke"]

                elif mutation == "missing-runtime-receiver":
                    steps.remove(receive)

                elif mutation == "duplicate-runtime-receiver":
                    steps.append(copy.deepcopy(receive))

                elif mutation == "missing-publication-receiver":
                    publish = jobs["publish"]["steps"]
                    publish.remove(next(
                        step for step in publish
                        if step.get("uses") == RECEIVE
                    ))

                elif mutation == "wrong-runtime-artifact-ids":
                    receive["with"]["artifact_ids"] = "123456"

                elif mutation == "wrong-runtime-digest":
                    receive["with"]["manifest_sha256"] = "a" * 64

                elif mutation == "wrong-runtime-attempt":
                    receive["with"]["producer_attempt"] = "1"

                elif mutation == "wrong-runtime-count":
                    receive["with"]["count"] = "1"

                elif mutation == "wrong-runtime-version":
                    receive["with"]["version"] = "1-1"

                elif mutation == "wrong-runtime-family":
                    receive["with"]["family"] = "thunar"

                elif mutation == "runtime-write-permission":
                    runtime["permissions"]["contents"] = "write"

                elif mutation == "runtime-environment":
                    runtime["environment"] = "arch-repo-publish"

                elif mutation == "runtime-continue-on-error":
                    runtime["continue-on-error"] = True

                elif mutation == "runtime-conditional-execution":
                    execute["if"] = expression("false")

                elif mutation == "runtime-ignored-execution-failure":
                    execute["continue-on-error"] = True

                elif mutation == "runtime-receiver-before-checkout":
                    steps[0], steps[1] = steps[1], steps[0]

                elif mutation == "runtime-additional-downloader":
                    steps.append({
                        "uses": "actions/download-artifact@"
                        "9000827ccba6bdab643e8b6fd33ac0654aef8333",
                    })

                elif mutation == "runtime-checkout-credentials":
                    checkout["with"]["persist-credentials"] = True

                elif mutation == "runtime-checkout-mutable-ref":
                    checkout["with"]["ref"] = "main"

                elif mutation == "runtime-network-enabled":
                    execute["run"] = execute["run"].replace(
                        "--network none", "--network bridge"
                    )

                elif mutation == "runtime-writable-input":
                    execute["run"] = execute["run"].replace(
                        "dst=/candidate-input,readonly",
                        "dst=/candidate-input",
                    )

                elif mutation == "runtime-privileged":
                    execute["run"] += "\\n# --privileged"

                elif mutation == "runtime-extra-step":
                    steps.append({"run": "true"})

                elif mutation == "runtime-missing-validation-dependency":
                    runtime["needs"].remove("validate")

                elif mutation == "approval-missing-runtime-dependency":
                    jobs["approval-ready"]["needs"].remove(
                        "runtime-smoke"
                    )

                elif mutation == "publication-missing-runtime-dependency":
                    jobs["publish"]["needs"].remove(
                        "runtime-smoke"
                    )

                elif mutation == "publication-unconditional":
                    jobs["publish"]["if"] = expression("always()")

                else:
                    self.fail(f"Unknown mutation: {mutation}")

                with self.assertRaises(ValueError):
                    verify_callers(name, document)

    def test_gameshell_runtime_protection_removal(self):
        name = "publish-gameshell.yml"

        verify_callers(name, self.documents[name])

        markers = (
            "--noscriptlet",
            "--hookdir /run/w01-disabled-hooks",
            "/usr/share/libalpm/hooks/*.hook",
            "/etc/pacman.d/hooks/*.hook",
            "ln -sfn /dev/null",
            '"/run/w01-disabled-hooks/${hook##*/}"',
            'mkdir -m 0755 "$scratch/input"',
            "--cap-add SETPCAP",
            "--log-driver none",
            "</dev/null >/dev/null 2>&1",
            'test "$inventory" = "$EXPECTED_PACKAGE"',
        )

        for marker in markers:
            with self.subTest(marker=marker):
                document = copy.deepcopy(
                    self.documents[name]
                )

                step = next(
                    item
                    for item in document["jobs"][
                        "runtime-smoke"
                    ]["steps"]
                    if item.get("name")
                    == "Install and smoke-test exact unsigned candidate"
                )

                self.assertIn(marker, step["run"])

                step["run"] = step["run"].replace(
                    marker,
                    "REMOVED_RUNTIME_PROTECTION",
                )

                with self.assertRaises(ValueError):
                    verify_callers(name, document)

    def test_other_publishers_cannot_add_runtime_receiver(self):
        for name in FAMILIES:
            if name == "publish-gameshell.yml":
                continue

            with self.subTest(workflow=name):
                document = copy.deepcopy(self.documents[name])

                document["jobs"]["runtime-smoke"] = {
                    "steps": [expected_receive(name)],
                }

                with self.assertRaises(ValueError):
                    verify_callers(name, document)

    def test_unregistered_publisher_rejected(self):
        with self.assertRaises(ValueError):
            verify_callers(
                "publish-unknown.yml",
                self.documents["publish-thunar.yml"],
            )

    def test_caller_mutations_rejected(self):
        name = "publish-thunar.yml"

        mutations = (
            "wrong-family",
            "wrong-version",
            "unconditional-upload",
            "ignored-upload-failure",
            "wrong-ids",
            "wrong-attempt",
            "wrong-digest",
            "wrong-count",
            "wrong-receiver-version",
            "ignored-receive-failure",
            "conditional-receiver",
            "wrong-output",
            "duplicate-upload",
            "duplicate-receiver",
            "missing-receiver",
            "receiver-in-validation",
            "upload-in-publication",
            "unknown-local-action",
            "missing-version-resolver",
            "altered-version-resolver",
            "missing-verification",
            "conditional-verification",
            "verification-before-receiver",
            "additional-downloader",
            "additional-raw-upload",
            "receiver-before-checkout",
        )

        for mutation in mutations:
            with self.subTest(mutation=mutation):
                document = copy.deepcopy(self.documents[name])

                validate = document["jobs"]["validate"]
                publish = document["jobs"]["publish"]

                producers = validate["steps"]
                consumers = publish["steps"]

                upload = next(
                    step for step in producers
                    if step.get("uses") == UPLOAD
                )

                receive = next(
                    step for step in consumers
                    if step.get("uses") == RECEIVE
                )

                version = next(
                    step for step in producers
                    if step.get("id") == "direct-transport-version"
                )

                verify = next(
                    step for step in consumers
                    if step.get("name") == "Verify validated candidate"
                )

                if mutation == "wrong-family":
                    upload["with"]["family"] = "yazi"

                elif mutation == "wrong-version":
                    upload["with"]["version"] = "1-1"

                elif mutation == "unconditional-upload":
                    upload["if"] = expression("always()")

                elif mutation == "ignored-upload-failure":
                    upload["continue-on-error"] = True

                elif mutation == "wrong-ids":
                    receive["with"]["artifact_ids"] = "123456"

                elif mutation == "wrong-attempt":
                    receive["with"]["producer_attempt"] = expression(
                        "github.run_attempt"
                    )

                elif mutation == "wrong-digest":
                    receive["with"]["manifest_sha256"] = "a" * 64

                elif mutation == "wrong-count":
                    receive["with"]["count"] = "1"

                elif mutation == "wrong-receiver-version":
                    receive["with"]["version"] = "1-1"

                elif mutation == "ignored-receive-failure":
                    receive["continue-on-error"] = True

                elif mutation == "conditional-receiver":
                    receive["if"] = expression("always()")

                elif mutation == "wrong-output":
                    validate["outputs"]["transport_attempt"] = expression(
                        "github.run_attempt"
                    )

                elif mutation == "duplicate-upload":
                    producers.append(copy.deepcopy(upload))

                elif mutation == "duplicate-receiver":
                    consumers.append(copy.deepcopy(receive))

                elif mutation == "missing-receiver":
                    consumers.remove(receive)

                elif mutation == "receiver-in-validation":
                    consumers.remove(receive)
                    producers.append(receive)

                elif mutation == "upload-in-publication":
                    producers.remove(upload)
                    consumers.append(upload)

                elif mutation == "unknown-local-action":
                    producers.append({
                        "uses": "./scripts/unreviewed"
                    })

                elif mutation == "missing-version-resolver":
                    producers.remove(version)

                elif mutation == "altered-version-resolver":
                    version["run"] = "true\n"

                elif mutation == "missing-verification":
                    consumers.remove(verify)

                elif mutation == "conditional-verification":
                    verify["if"] = expression("false")

                elif mutation == "verification-before-receiver":
                    consumers.remove(verify)
                    consumers.insert(
                        consumers.index(receive), verify
                    )

                elif mutation == "additional-downloader":
                    consumers.append({
                        "uses": (
                            "actions/download-artifact@"
                            "9000827ccba6bdab643e8b6fd33ac0654aef8333"
                        )
                    })

                elif mutation == "additional-raw-upload":
                    producers.append({
                        "uses": (
                            "actions/upload-artifact@"
                            "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
                        ),
                        "with": {"archive": False},
                    })

                elif mutation == "receiver-before-checkout":
                    consumers.remove(receive)
                    consumers.insert(0, receive)

                else:
                    self.fail(f"Unknown mutation: {mutation}")

                with self.assertRaises(ValueError):
                    verify_callers(name, document)

    def test_special_version_selection_rejected_when_changed(self):
        for name in SPECIAL_VERSIONS:
            with self.subTest(workflow=name):
                document = copy.deepcopy(self.documents[name])

                upload = next(
                    step
                    for step in document["jobs"]["validate"]["steps"]
                    if step.get("uses") == UPLOAD
                )

                upload["with"]["version"] = VERSION

                with self.assertRaises(ValueError):
                    verify_callers(name, document)



    def test_dependency_policy_integration(self):
        from test_workflow_credentials import dependency_violations

        for name, document in self.documents.items():
            with self.subTest(workflow=name):
                self.assertEqual(
                    dependency_violations(document, filename=name),
                    [],
                )

    def test_local_actions_without_registered_caller_rejected(self):
        from test_workflow_credentials import dependency_violations

        document = self.documents["publish-thunar.yml"]

        for filename in (None, "unknown.yml", "publish-unknown.yml"):
            with self.subTest(filename=filename):
                self.assertTrue(
                    dependency_violations(
                        document, filename=filename
                    )
                )

    def test_wrong_composite_binding_rejected_by_dependency_policy(self):
        from test_workflow_credentials import dependency_violations

        name = "publish-thunar.yml"
        document = copy.deepcopy(self.documents[name])

        step = next(
            step
            for step in document["jobs"]["publish"]["steps"]
            if step.get("uses") == RECEIVE
        )

        step["with"]["producer_attempt"] = expression(
            "github.run_attempt"
        )

        self.assertTrue(
            dependency_violations(document, filename=name)
        )


if __name__ == "__main__":
    unittest.main()
