import copy
import re
import unittest
from pathlib import Path

from test_workflow_credentials import (
    load_workflow,
    PUBLISHERS,
    permission_violations,
)

ROOT = Path(__file__).resolve().parents[2]

SIGNER = "bash scripts/package-pipeline/sign-approved-repository.sh"
PUBLISHER = "bash scripts/package-pipeline/publish-verified-repository.sh"
AUTHORIZER = "python3 -I -B scripts/package-pipeline/authorize-protected-release.py signing"

SIGNING_ENV = {
    "ARCH_REPO_SIGNING_KEY":
        "${{ secrets.ARCH_REPO_SIGNING_KEY }}",
    "ARCH_REPO_SIGNING_PASSPHRASE":
        "${{ secrets.ARCH_REPO_SIGNING_PASSPHRASE }}",
    "GH_TOKEN": "${{ github.token }}",
    "GH_REPO": "${{ github.repository }}",
}

PUBLICATION_ENV = {
    "GH_TOKEN": "${{ github.token }}",
    "GH_REPO": "${{ github.repository }}",
}

SECRET = re.compile(r"ARCH_REPO_SIGNING_(?:KEY|PASSPHRASE)", re.I)

PRIVATE = re.compile(
    r"sign-approved-repository\.sh"
    r"|assemble-repository\.sh"
    r"|--detach-sign"
    r"|--export-secret",
    re.I,
)


def contains(value, pattern):
    if isinstance(value, dict):
        return any(
            contains(key, pattern) or contains(item, pattern)
            for key, item in value.items()
        )

    if isinstance(value, list):
        return any(contains(item, pattern) for item in value)

    return isinstance(value, str) and bool(pattern.search(value))


# Exact non-executing qualification operation.
SYNTAX_ONLY_STEP = {'name': 'Verify shell syntax', 'run': 'set -euo pipefail\nfor script in \\\n  scripts/package-pipeline/assemble-repository.sh \\\n  scripts/package-pipeline/publish-repository.sh \\\n  scripts/package-pipeline/isolated-gnupg.sh \\\n  scripts/package-pipeline/sign-approved-repository.sh \\\n  scripts/package-pipeline/publish-verified-repository.sh\ndo\n  bash -n "$script"\ndone\n'}


def verify_signing_policy(filename, document):
    root = {
        key: value for key, value in document.items()
        if key != "jobs"
    }

    assert not contains(root, SECRET), "Workflow-level signing credentials"

    for name, job in document["jobs"].items():
        if filename not in PUBLISHERS or name != "publish":
            assert not contains(job, SECRET), (
                "Unauthorized signing credentials", name
            )
            inspected_job = copy.deepcopy(job)

            if (
                filename == "test-package-pipeline.yml"
                and name == "validate"
            ):
                steps = inspected_job["steps"]

                matches = [
                    i for i, step in enumerate(steps)
                    if step == SYNTAX_ONLY_STEP
                ]

                assert len(matches) == 1, (
                    "Missing or modified syntax-only qualification"
                )

                steps.pop(matches[0])

            assert not contains(inspected_job, PRIVATE), (
                "Unauthorized signing operation", name
            )

            assert not contains(
                inspected_job,
                re.compile(
                    r"publish-(?:verified-)?repository\.sh"
                ),
            ), ("Unauthorized publication", name)
            continue

        assert not permission_violations(filename, document)

        assert job["environment"] == {
            "name": "arch-repo-publish"
        }

        header = {
            key: value for key, value in job.items()
            if key != "steps"
        }

        assert not contains(header, SECRET)

        steps = job["steps"]

        signers = [
            i for i, step in enumerate(steps)
            if step.get("run") == SIGNER
        ]

        publishers = [
            i for i, step in enumerate(steps)
            if step.get("run") == PUBLISHER
        ]

        assert len(signers) == len(publishers) == 1

        sign = signers[0]
        publish = publishers[0]

        assert publish == sign + 1

        assert steps[sign] == {
            "name": "Sign and assemble approved repository",
            "env": SIGNING_ENV,
            "run": SIGNER,
        }

        assert steps[publish] == {
            "name": "Publish rolling Arch repository",
            "env": PUBLICATION_ENV,
            "run": PUBLISHER,
        }

        names = [step.get("name") for step in steps]

        receive = names.index("Receive verified package candidate")
        verify = names.index("Verify validated candidate")
        checkout = names.index("Checkout package infrastructure")

        authorize = sign - 1
        assert checkout < receive < verify < authorize
        assert steps[authorize] == {
            "name": "Authorize fresh protected release",
            "env": PUBLICATION_ENV,
            "run": AUTHORIZER,
        }

        for i, step in enumerate(steps):
            if i == sign:
                continue

            assert not contains(step, SECRET)
            assert not contains(step, PRIVATE)

            if i != publish:
                assert not contains(
                    step,
                    re.compile(
                        r"publish-(?:verified-)?repository\.sh"
                    ),
                )

        # No candidate build or installation in a signing job.
        for step in steps:
            assert not contains(
                step.get("run", ""),
                re.compile(
                    r"\bmakepkg\b"
                    r"|(?:^|\s)source\s+.*PKGBUILD"
                    r"|\bpacman\s+[^\n]*-U\b",
                    re.M,
                ),
            )


class SigningWorkflowPolicyTests(unittest.TestCase):
    def test_all_workflows(self):
        paths = sorted((ROOT / ".github/workflows").glob("*.yml"))

        for path in paths:
            with self.subTest(workflow=path.name):
                verify_signing_policy(
                    path.name,
                    load_workflow(path.read_text()),
                )

    def test_syntax_exception_cannot_execute_signing(self):
        filename = "test-package-pipeline.yml"

        original = load_workflow(
            (ROOT / ".github/workflows" / filename).read_text()
        )

        verify_signing_policy(filename, original)

        for mutation in (
            "execute-instead-of-check",
            "append-signing-command",
            "append-publication-command",
            "secret-on-syntax-step",
            "duplicate-exception",
            "additional-signing-step",
            "additional-publication-step",
        ):
            with self.subTest(mutation=mutation):
                document = copy.deepcopy(original)
                steps = document["jobs"]["validate"]["steps"]

                index = next(
                    i for i, step in enumerate(steps)
                    if step == SYNTAX_ONLY_STEP
                )

                step = steps[index]

                if mutation == "execute-instead-of-check":
                    step["run"] = step["run"].replace(
                        'bash -n "$script"',
                        'bash "$script"',
                    )

                elif mutation == "append-signing-command":
                    step["run"] += "\\n" + SIGNER

                elif mutation == "append-publication-command":
                    step["run"] += "\\n" + PUBLISHER

                elif mutation == "secret-on-syntax-step":
                    step["env"] = dict(SIGNING_ENV)

                elif mutation == "duplicate-exception":
                    steps.append(copy.deepcopy(step))

                elif mutation == "additional-signing-step":
                    steps.append({"run": SIGNER})

                elif mutation == "additional-publication-step":
                    steps.append({"run": PUBLISHER})

                with self.assertRaises(AssertionError):
                    verify_signing_policy(filename, document)

    def test_reject_signing_regressions(self):
        filename = "publish-broot.yml"

        original = load_workflow(
            (ROOT / ".github/workflows" / filename).read_text()
        )

        for mutation in (
            "job-secret",
            "validation-secret",
            "wrong-environment",
            "ignored-signing-failure",
            "unconditional-publication",
            "publication-secret",
            "candidate-build",
            "legacy-import",
            "wrong-order",
            "missing-verification",
        ):
            with self.subTest(mutation=mutation):
                document = copy.deepcopy(original)
                job = document["jobs"]["publish"]
                steps = job["steps"]

                i = next(
                    i for i, step in enumerate(steps)
                    if step.get("run") == SIGNER
                )

                if mutation == "job-secret":
                    job["env"] = dict(SIGNING_ENV)

                elif mutation == "validation-secret":
                    document["jobs"]["validate"]["env"] = (
                        dict(SIGNING_ENV)
                    )

                elif mutation == "wrong-environment":
                    job["environment"] = {"name": "unprotected"}

                elif mutation == "ignored-signing-failure":
                    steps[i]["continue-on-error"] = True

                elif mutation == "unconditional-publication":
                    steps[i + 1]["if"] = "${{ always() }}"

                elif mutation == "publication-secret":
                    steps[i + 1]["env"] = dict(SIGNING_ENV)

                elif mutation == "candidate-build":
                    steps.insert(i, {"run": "makepkg --noconfirm"})

                elif mutation == "legacy-import":
                    steps.insert(i, {
                        "env": dict(SIGNING_ENV),
                        "run": "gpg --import",
                    })

                elif mutation == "wrong-order":
                    steps[i], steps[i + 1] = steps[i + 1], steps[i]

                elif mutation == "missing-verification":
                    steps.remove(next(
                        step for step in steps
                        if step.get("name") ==
                            "Verify validated candidate"
                    ))

                with self.assertRaises((AssertionError, ValueError)):
                    verify_signing_policy(filename, document)


if __name__ == "__main__":
    unittest.main()
