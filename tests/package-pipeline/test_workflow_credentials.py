"""Regression coverage for checkout credential persistence."""

from pathlib import Path
import copy
import re
import unittest

import yaml


WORKFLOWS = (
    Path(__file__).resolve().parents[2]
    / ".github"
    / "workflows"
)



class WorkflowLoader(yaml.SafeLoader):
    """Reject ambiguous Boolean aliases and duplicate mapping keys."""

    def construct_mapping(self, node, deep=False):
        keys = set()

        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=False)

            if key in keys:
                raise ValueError(f"Duplicate YAML mapping key: {key}")

            keys.add(key)

        return super().construct_mapping(node, deep=deep)


WorkflowLoader.yaml_implicit_resolvers = copy.deepcopy(
    yaml.SafeLoader.yaml_implicit_resolvers
)

for character, resolvers in list(
    WorkflowLoader.yaml_implicit_resolvers.items()
):
    WorkflowLoader.yaml_implicit_resolvers[character] = [
        (tag, pattern)
        for tag, pattern in resolvers
        if tag != "tag:yaml.org,2002:bool"
    ]

WorkflowLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|false)$"),
    list("tf"),
)


def load_workflow(source):
    return yaml.load(source, Loader=WorkflowLoader)


def checkout_violations(document):
    violations = []

    for job_name, job in document["jobs"].items():
        for index, step in enumerate(
            job.get("steps", []), start=1
        ):
            action = step.get("uses", "")

            if not action.lower().startswith(
                "actions/checkout@"
            ):
                continue

            inputs = step.get("with", {})

            if not isinstance(inputs, dict):
                violations.append((job_name, index))
                continue

            if inputs.get("persist-credentials") is not False:
                violations.append((job_name, index))

    return violations


class WorkflowCredentialTests(unittest.TestCase):
    def test_all_workflows_disable_checkout_persistence(self):
        paths = sorted(
            path
            for path in WORKFLOWS.iterdir()
            if path.suffix in {".yml", ".yaml"}
        )

        self.assertTrue(paths)

        checkout_count = 0

        for path in paths:
            with self.subTest(workflow=path.name):
                document = load_workflow(path.read_text())

                self.assertIsInstance(document, dict)
                self.assertIsInstance(document["jobs"], dict)

                self.assertEqual(
                    checkout_violations(document),
                    [],
                )

                for job in document["jobs"].values():
                    for step in job.get("steps", []):
                        if step.get("uses", "").lower().startswith(
                            "actions/checkout@"
                        ):
                            checkout_count += 1

        self.assertGreater(checkout_count, 0)

    @staticmethod
    def fixture(*steps):
        return {
            "jobs": {
                "validate": {
                    "steps": list(steps),
                },
            },
        }

    def test_explicit_false_is_accepted(self):
        document = self.fixture({
            "uses": "actions/checkout@v6",
            "with": {"persist-credentials": False},
        })

        self.assertEqual(checkout_violations(document), [])

    def test_missing_inputs_are_rejected(self):
        document = self.fixture({
            "uses": "actions/checkout@v6",
        })

        self.assertEqual(
            checkout_violations(document),
            [("validate", 1)],
        )

    def test_missing_persistence_setting_is_rejected(self):
        document = self.fixture({
            "uses": "actions/checkout@v6",
            "with": {"fetch-depth": 0},
        })

        self.assertEqual(
            checkout_violations(document),
            [("validate", 1)],
        )

    def test_unsafe_persistence_values_are_rejected(self):
        for value in (
            True,
            "true",
            "false",
            None,
            0,
            "${{ inputs.persist_credentials }}",
        ):
            with self.subTest(value=value):
                document = self.fixture({
                    "uses": "actions/checkout@v6",
                    "with": {"persist-credentials": value},
                })

                self.assertEqual(
                    checkout_violations(document),
                    [("validate", 1)],
                )

    def test_malformed_inputs_are_rejected(self):
        for value in (None, [], "false"):
            with self.subTest(value=value):
                document = self.fixture({
                    "uses": "actions/checkout@v6",
                    "with": value,
                })

                self.assertEqual(
                    checkout_violations(document),
                    [("validate", 1)],
                )

    def test_pinned_checkout_is_covered(self):
        document = self.fixture({
            "uses": "actions/checkout@" + "a" * 40,
        })

        self.assertEqual(
            checkout_violations(document),
            [("validate", 1)],
        )

    def test_action_name_case_does_not_bypass_policy(self):
        document = self.fixture({
            "uses": "Actions/Checkout@v6",
        })

        self.assertEqual(
            checkout_violations(document),
            [("validate", 1)],
        )

    def test_every_checkout_is_checked(self):
        document = self.fixture(
            {
                "uses": "actions/checkout@v6",
                "with": {"persist-credentials": False},
            },
            {
                "uses": "actions/checkout@v6",
            },
        )

        document["jobs"]["publish"] = {
            "steps": [
                {"uses": "actions/checkout@v6"},
            ],
        }

        self.assertEqual(
            checkout_violations(document),
            [
                ("validate", 2),
                ("publish", 1),
            ],
        )

    def test_unrelated_actions_are_ignored(self):
        document = self.fixture(
            {"uses": "actions/upload-artifact@v8"},
            {"run": "echo validation"},
        )

        self.assertEqual(checkout_violations(document), [])



PRODUCTION_GUARD = (
    "github.repository == 'T4T3Z0R/packages' && "
    "github.ref == 'refs/heads/main'"
)

PUBLISHERS = {
    "publish-broot.yml",
    "publish-engrampa.yml",
    "publish-gameshell.yml",
    "publish-ghostty.yml",
    "publish-keepassxc.yml",
    "publish-moonlight-qt.yml",
    "publish-mousepad.yml",
    "publish-noctalia-custom.yml",
    "publish-noctalia-greeter.yml",
    "publish-syncthing.yml",
    "publish-thunar.yml",
    "publish-wezterm.yml",
    "publish-yazi.yml",
}

READ_ONLY = {"contents": "read"}

PUBLICATION_PERMISSIONS = {
    "actions": "read",
    "contents": "write",
    "issues": "read",
    "pull-requests": "read",
}

WRITERS = {
    (name, "publish"): PUBLICATION_PERMISSIONS
    for name in PUBLISHERS
}

WRITERS.update({
    ("check-package-upstream.yml", "write-reviews"): {
        "contents": "read",
        "issues": "write",
    },
    ("create-package-candidate-review.yml", "create-review"): {
        "contents": "read",
        "issues": "write",
    },
    ("maintain-package-history.yml", "recover"): {
        "actions": "read",
        "contents": "write",
    },
    ("package-validation-controller.yml", "dispatch-release-approval"): {
        "actions": "write",
        "contents": "read",
        "issues": "read",
        "pull-requests": "read",
    },
    ("reconcile-package-candidates.yml", "reconcile"): {
        "actions": "read",
        "contents": "read",
        "issues": "write",
        "pull-requests": "read",
    },
    ("review-package-candidate-approval.yml", "create-selection-pr"): {
        "contents": "write",
        "issues": "read",
        "pull-requests": "write",
    },
    ("review-package-candidate-approval.yml", "dispatch-selection-ci"): {
        "actions": "write",
        "contents": "read",
        "issues": "read",
        "pull-requests": "read",
    },
})

PROTECTED_JOBS = {
    (name, "publish") for name in PUBLISHERS
} | {
    ("maintain-package-history.yml", "recover"),
}

GUARDED_JOBS = set(WRITERS) | {
    (name, "approval-ready") for name in PUBLISHERS
}


def normalized_guard(condition):
    if not isinstance(condition, str):
        return ""

    condition = condition.strip()

    if condition.startswith("${{") and condition.endswith("}}"):
        condition = condition[3:-2].strip()

    return condition


def expected_guard(identity):
    workflow, job = identity

    if workflow in PUBLISHERS:
        if workflow == "publish-gameshell.yml":
            condition = (
                "needs.detect.outputs.update == 'true' && "
                "github.event_name == 'workflow_dispatch' && "
                "inputs.publish == true"
            )
        elif workflow in {
            "publish-noctalia-custom.yml",
            "publish-noctalia-greeter.yml",
        }:
            condition = "inputs.publish == true"
        else:
            condition = (
                "github.event_name == 'workflow_dispatch' && "
                "inputs.publish == true"
            )
    else:
        conditions = {
            ("check-package-upstream.yml", "write-reviews"):
                "github.event_name == 'schedule'",
            ("create-package-candidate-review.yml", "create-review"):
                None,
            ("maintain-package-history.yml", "recover"):
                "github.event_name == 'workflow_dispatch' && "
                "inputs.mode == 'recover'",
            ("package-validation-controller.yml", "dispatch-release-approval"):
                "github.event_name == 'push' && "
                "github.ref == 'refs/heads/main' && "
                "github.actor == 'T4T3Z0R' && "
                "needs.verify-merged-selection.outputs.decision == 'review_validation'",
            ("reconcile-package-candidates.yml", "reconcile"):
                "github.event_name != 'workflow_run' || "
                "github.event.workflow_run.conclusion == 'success'",
            ("review-package-candidate-approval.yml", "create-selection-pr"):
                "github.event_name == 'issues' && "
                "github.actor == 'T4T3Z0R' && "
                "(needs.evaluate.outputs.status == 'template_pr_ready' || "
                "needs.evaluate.outputs.status == 'fixed_pr_ready')",
            ("review-package-candidate-approval.yml", "dispatch-selection-ci"):
                "github.event_name == 'issues' && "
                "github.actor == 'T4T3Z0R' && "
                "needs.create-selection-pr.result == 'success'",
        }

        condition = conditions[identity]

    if condition is None:
        return PRODUCTION_GUARD

    return f"{PRODUCTION_GUARD} && ({condition})"


def permission_violations(filename, document):
    violations = []

    workflow_permissions = document.get("permissions")

    if not isinstance(workflow_permissions, dict):
        return ["Missing or non-explicit workflow permissions"]

    if any(value != "read" for value in workflow_permissions.values()):
        violations.append("Unexpected workflow-level authority")

    for name, job in document["jobs"].items():
        identity = (filename, name)

        permissions = job.get(
            "permissions",
            workflow_permissions,
        )

        if not isinstance(permissions, dict):
            violations.append(f"{name}: invalid permissions")
            continue

        expected = WRITERS.get(identity)

        if expected is not None:
            if job.get("permissions") != expected:
                violations.append(
                    f"{name}: incorrect explicit writer permissions"
                )
        elif any(value != "read" for value in permissions.values()):
            violations.append(
                f"{name}: unauthorized token permissions"
            )

        if identity in GUARDED_JOBS:
            if normalized_guard(job.get("if")) != expected_guard(identity):
                violations.append(f"{name}: incorrect production guard")

        if identity in PROTECTED_JOBS:
            if job.get("environment") != {"name": "arch-repo-publish"}:
                violations.append(f"{name}: incorrect publication environment")

    return violations


class WorkflowPermissionTests(unittest.TestCase):
    def test_workflow_permissions(self):
        paths = sorted(
            path for path in WORKFLOWS.iterdir()
            if path.suffix in {".yml", ".yaml"}
        )

        self.assertTrue(paths)

        observed_writers = set()
        observed_guards = set()
        observed_publishers = set()

        for path in paths:
            document = load_workflow(path.read_text())

            with self.subTest(workflow=path.name):
                self.assertEqual(
                    permission_violations(path.name, document),
                    [],
                )

                if path.name in PUBLISHERS:
                    observed_publishers.add(path.name)
                    self.assertEqual(document["permissions"], READ_ONLY)

                for name in document["jobs"]:
                    identity = (path.name, name)

                    if identity in WRITERS:
                        observed_writers.add(identity)

                    if identity in GUARDED_JOBS:
                        observed_guards.add(identity)

        self.assertEqual(observed_publishers, PUBLISHERS)
        self.assertEqual(observed_writers, set(WRITERS))
        self.assertEqual(observed_guards, GUARDED_JOBS)

    def test_implicit_or_broad_workflow_permissions_rejected(self):
        for permissions in (None, "write-all", "read-all",
                            {"contents": "write"}):
            with self.subTest(permissions=permissions):
                document = {
                    "permissions": permissions,
                    "jobs": {},
                }

                self.assertTrue(
                    permission_violations("example.yml", document)
                )

    def test_unapproved_writer_rejected(self):
        document = {
            "permissions": READ_ONLY,
            "jobs": {
                "validate": {
                    "permissions": {"contents": "write"},
                },
            },
        }

        self.assertTrue(
            permission_violations("example.yml", document)
        )

    def test_publication_boundary(self):
        filename = "publish-broot.yml"

        document = {
            "permissions": READ_ONLY,
            "jobs": {
                "publish": {
                    "permissions": PUBLICATION_PERMISSIONS.copy(),
                    "environment": {"name": "arch-repo-publish"},
                    "if": expected_guard((filename, "publish")),
                },
            },
        }

        self.assertEqual(
            permission_violations(filename, document),
            [],
        )

        mutations = (
            ("permissions", {"contents": "write", "actions": "write"}),
            ("permissions", {"contents": "read"}),
            ("environment", None),
            ("environment", {"name": "unprotected"}),
            ("if", None),
            ("if", PRODUCTION_GUARD),
            ("if", expected_guard((filename, "publish")) + " || true"),
            ("if", "inputs.publish == true"),
        )

        for key, value in mutations:
            with self.subTest(key=key, value=value):
                modified = copy.deepcopy(document)
                modified["jobs"]["publish"][key] = value

                self.assertTrue(
                    permission_violations(filename, modified)
                )

    def test_ambiguous_checkout_booleans_rejected(self):
        for value in ("off", "no", "False", "'false'", "0", "null"):
            with self.subTest(value=value):
                document = load_workflow(
                    "jobs:\n"
                    "  validate:\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@v6\n"
                    "        with:\n"
                    f"          persist-credentials: {value}\n"
                )

                self.assertTrue(checkout_violations(document))

    def test_duplicate_mapping_keys_rejected(self):
        with self.assertRaises(ValueError):
            load_workflow(
                "permissions:\n"
                "  contents: write\n"
                "  contents: read\n"
            )



NOTIFICATION_ENVIRONMENT = "packages-notifications"

NOTIFICATION_JOBS = {
    (name, "approval-ready")
    for name in PUBLISHERS
} | {
    ("check-package-upstream.yml", "write-reviews"),
    ("create-package-candidate-review.yml", "create-review"),
}

NOTIFICATION_SECRETS = {
    "PUSHOVER_APP_TOKEN",
    "PUSHOVER_USER_KEY",
}

NOTIFICATION_PATTERN = re.compile(
    r"""(?i)\bsecrets\s*(?:\.\s*"""
    r"""(PUSHOVER_APP_TOKEN|PUSHOVER_USER_KEY)\b|"""
    r"""\[\s*['"](PUSHOVER_APP_TOKEN|PUSHOVER_USER_KEY)['"]\s*\])"""
)


def notification_refs(value):
    if isinstance(value, dict):
        found = set()

        for key, item in value.items():
            found |= notification_refs(key)
            found |= notification_refs(item)

        return found

    if isinstance(value, list):
        found = set()

        for item in value:
            found |= notification_refs(item)

        return found

    if isinstance(value, str):
        return {
            (a or b).upper()
            for a, b in NOTIFICATION_PATTERN.findall(value)
        }

    return set()


def notification_violations(filename, document):
    violations = []

    root = {
        key: value
        for key, value in document.items()
        if key != "jobs"
    }

    if notification_refs(root):
        violations.append(
            "Unexpected workflow-level notification credentials"
        )

    for name, job in document["jobs"].items():
        identity = (filename, name)
        refs = notification_refs(job)

        environment = job.get("environment")

        if isinstance(environment, dict):
            environment = environment.get("name")

        if identity in NOTIFICATION_JOBS:
            if refs != NOTIFICATION_SECRETS:
                violations.append(
                    f"{name}: incorrect notification credential pair"
                )

            if job.get("environment") != NOTIFICATION_ENVIRONMENT:
                violations.append(
                    f"{name}: incorrect notification environment"
                )

            if normalized_guard(job.get("if")) != expected_guard(identity):
                violations.append(
                    f"{name}: incorrect notification production guard"
                )

        else:
            if refs:
                violations.append(
                    f"{name}: unauthorized notification credential consumer"
                )

            if environment == NOTIFICATION_ENVIRONMENT:
                violations.append(
                    f"{name}: unauthorized notification environment access"
                )

    return violations


class NotificationCredentialTests(unittest.TestCase):
    def test_notification_credential_policy(self):
        observed = set()

        paths = sorted(
            path for path in WORKFLOWS.iterdir()
            if path.suffix in {".yml", ".yaml"}
        )

        self.assertTrue(paths)

        for path in paths:
            document = load_workflow(path.read_text())

            with self.subTest(workflow=path.name):
                self.assertEqual(
                    notification_violations(path.name, document),
                    [],
                )

                for name, job in document["jobs"].items():
                    if notification_refs(job):
                        observed.add((path.name, name))

        self.assertEqual(observed, NOTIFICATION_JOBS)
        self.assertEqual(len(observed), 15)

    @staticmethod
    def fixture():
        identity = ("publish-broot.yml", "approval-ready")

        return {
            "jobs": {
                "approval-ready": {
                    "environment": NOTIFICATION_ENVIRONMENT,
                    "if": expected_guard(identity),
                    "steps": [
                        {
                            "env": {
                                "TOKEN": "${{ secrets.PUSHOVER_APP_TOKEN }}",
                                "USER": "${{ secrets['PUSHOVER_USER_KEY'] }}",
                            },
                            "run": "notify",
                        }
                    ],
                },
            },
        }

    def test_expected_notification_consumer_accepted(self):
        self.assertEqual(
            notification_violations(
                "publish-broot.yml", self.fixture()
            ),
            [],
        )

    def test_incorrect_notification_environment_rejected(self):
        for value in (
            None,
            "arch-repo-publish",
            "unprotected",
            "${{ inputs.environment }}",
            {"name": NOTIFICATION_ENVIRONMENT},
        ):
            with self.subTest(value=value):
                document = self.fixture()
                document["jobs"]["approval-ready"]["environment"] = value

                self.assertTrue(
                    notification_violations(
                        "publish-broot.yml", document
                    )
                )

    def test_missing_notification_credential_rejected(self):
        document = self.fixture()

        del document["jobs"]["approval-ready"]["steps"][0]["env"]["USER"]

        self.assertTrue(
            notification_violations(
                "publish-broot.yml", document
            )
        )

    def test_incorrect_notification_guard_rejected(self):
        for condition in (
            None,
            "true",
            PRODUCTION_GUARD,
            expected_guard(
                ("publish-broot.yml", "approval-ready")
            ) + " || true",
        ):
            with self.subTest(condition=condition):
                document = self.fixture()
                document["jobs"]["approval-ready"]["if"] = condition

                self.assertTrue(
                    notification_violations(
                        "publish-broot.yml", document
                    )
                )

    def test_unapproved_notification_consumer_rejected(self):
        document = {
            "jobs": {
                "build": {
                    "env": {
                        "TOKEN": "${{ secrets['pushover_app_token'] }}",
                    },
                },
            },
        }

        self.assertTrue(
            notification_violations("example.yml", document)
        )

    def test_unapproved_environment_access_rejected(self):
        for environment in (
            NOTIFICATION_ENVIRONMENT,
            {"name": NOTIFICATION_ENVIRONMENT},
        ):
            with self.subTest(environment=environment):
                document = {
                    "jobs": {
                        "build": {
                            "environment": environment,
                        },
                    },
                }

                self.assertTrue(
                    notification_violations("example.yml", document)
                )

    def test_workflow_level_notification_credentials_rejected(self):
        document = {
            "env": {
                "TOKEN": "${{ secrets.PUSHOVER_APP_TOKEN }}",
            },
            "jobs": {},
        }

        self.assertTrue(
            notification_violations("example.yml", document)
        )




# W01-D: Reviewed immutable workflow dependency boundary.
# Update these identities only through reviewed dependency changes.
APPROVED_ACTIONS = frozenset({
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
})

APPROVED_ARCH_IMAGE = (
    "docker.io/archlinux/archlinux@sha256:"
    "b7a32ec7d45aec1ff470ab93f5f8d886de774e718a452957fbb99a457cc9178c"
)


def dependency_violations(document, filename=None):
    violations = []

    from test_composite_callers import (
        FAMILIES, UPLOAD, RECEIVE, verify_callers,
    )

    approved_local = set()

    if filename in FAMILIES:
        try:
            verify_callers(filename, document)
        except (ValueError, KeyError, TypeError) as error:
            violations.append(
                (filename, "invalid composite caller", str(error))
            )
        else:
            approved_local = {UPLOAD, RECEIVE}

    for job_name, job in document["jobs"].items():
        if "uses" in job:
            violations.append(
                (job_name, "unreviewed reusable workflow")
            )

        for index, step in enumerate(
            job.get("steps", []), start=1
        ):
            if "uses" not in step:
                continue

            action = step["uses"]

            if (
                not isinstance(action, str)
                or (action not in APPROVED_ACTIONS and action not in approved_local)
            ):
                violations.append(
                    (job_name, index, "unapproved action")
                )

        if "container" in job:
            container = job["container"]

            if isinstance(container, dict):
                image = container.get("image")
            else:
                image = container

            if image != APPROVED_ARCH_IMAGE:
                violations.append(
                    (job_name, "unapproved job image")
                )

            if not any(
                isinstance(step.get("run"), str)
                and re.search(
                    r"\bpacman\s+-Syu\b",
                    step["run"],
                )
                for step in job.get("steps", [])
            ):
                violations.append(
                    (job_name, "rolling upgrade missing")
                )

        if "services" in job:
            violations.append(
                (job_name, "unreviewed service containers")
            )

    return violations


class WorkflowDependencyTests(unittest.TestCase):
    @staticmethod
    def fixture():
        return {
            "jobs": {
                "validate": {
                    "container": {
                        "image": APPROVED_ARCH_IMAGE,
                    },
                    "steps": [
                        {
                            "run": (
                                "pacman -Syu --noconfirm "
                                "--needed git"
                            ),
                        },
                        {
                            "uses": (
                                "actions/checkout@"
                                "3d3c42e5aac5ba805825da76410c181273ba90b1"
                            ),
                            "with": {
                                "persist-credentials": False,
                            },
                        },
                    ],
                },
            },
        }

    def test_all_workflow_dependencies_approved(self):
        paths = sorted(
            path for path in WORKFLOWS.iterdir()
            if path.suffix in {".yml", ".yaml"}
        )

        self.assertTrue(paths)

        actions = 0
        containers = 0

        for path in paths:
            with self.subTest(workflow=path.name):
                document = load_workflow(path.read_text())

                self.assertEqual(
                    dependency_violations(
                        document, filename=path.name
                    ),
                    [],
                )

                for job in document["jobs"].values():
                    containers += int("container" in job)
                    actions += sum(
                        "uses" in step
                        for step in job.get("steps", [])
                    )

        self.assertGreater(actions, 0)
        self.assertGreater(containers, 0)

    def test_reviewed_dependencies_accepted(self):
        self.assertEqual(
            dependency_violations(self.fixture()),
            [],
        )

    def test_mutable_and_unapproved_actions_rejected(self):
        for action in (
            "actions/checkout@v6",
            "actions/checkout@v7",
            "actions/checkout@v7.0.1",
            "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
            "actions/checkout@main",
            "actions/checkout@" + "a" * 40,
            "other/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1",
            "./.github/actions/unknown",
            "docker://archlinux:latest",
            None,
            [],
        ):
            with self.subTest(action=action):
                document = self.fixture()

                document["jobs"]["validate"]["steps"][1][
                    "uses"
                ] = action

                self.assertTrue(
                    dependency_violations(document)
                )

    def test_mutable_and_unapproved_images_rejected(self):
        for image in (
            "archlinux:latest",
            "docker.io/library/archlinux@sha256:375a401bb3c6376b37f40b6dfa25067db37ec78d0b7af67ae6315f43a0184a9d",
            "docker.io/library/archlinux:latest",
            "docker.io/archlinux/archlinux@sha256:" + "a" * 64,
            APPROVED_ARCH_IMAGE.replace(
                "docker.io/archlinux/",
                "example.invalid/archlinux/",
            ),
            None,
        ):
            with self.subTest(image=image):
                document = self.fixture()

                document["jobs"]["validate"]["container"] = {
                    "image": image,
                }

                self.assertTrue(
                    dependency_violations(document)
                )

    def test_unreviewed_reusable_workflow_rejected(self):
        document = {
            "jobs": {
                "external": {
                    "uses": (
                        "other/repository/"
                        ".github/workflows/build.yml@main"
                    ),
                },
            },
        }

        self.assertTrue(
            dependency_violations(document)
        )

    def test_unreviewed_services_rejected(self):
        document = self.fixture()

        document["jobs"]["validate"]["services"] = {
            "database": {
                "image": "postgres:latest",
            },
        }

        self.assertTrue(
            dependency_violations(document)
        )

    def test_rolling_upgrade_removal_rejected(self):
        document = self.fixture()

        document["jobs"]["validate"]["steps"][0][
            "run"
        ] = "pacman -Sy --noconfirm git"

        self.assertTrue(
            dependency_violations(document)
        )




# W01-D6: Explicit cache authority policy.
CACHE_WRITE_EXCEPTION = None


def cache_authority_violations(name, document):
    violations = []

    if document.get("cache-mode") != "none":
        violations.append("workflow cache authority must be none")

    for job_name, job in document.get("jobs", {}).items():
        approved = (name, job_name) == CACHE_WRITE_EXCEPTION

        if approved:
            if job.get("cache-mode") != "write":
                violations.append("approved cache mode missing")
        elif "cache-mode" in job:
            violations.append("unauthorized job cache override")

        cache_steps = [
            step for step in job.get("steps", [])
            if str(step.get("uses", "")).lower().startswith(
                "actions/cache"
            )
        ]

        if not approved:
            if cache_steps:
                violations.append("unauthorized cache consumer")
            continue

        expected = [
            {
                "name": "Restore ccache",
                "uses": (
                    "actions/cache/restore@"
                    "0057852bfaa89a56745cba8c7296529d2fc39830"
                ),
                "with": {
                    "path": ".ccache",
                    "key": "ccache-arch-${{ github.sha }}",
                    "restore-keys": "ccache-arch-",
                },
            },
            {
                "name": "Save ccache",
                "if": "github.event_name == 'push'",
                "uses": (
                    "actions/cache/save@"
                    "0057852bfaa89a56745cba8c7296529d2fc39830"
                ),
                "with": {
                    "path": ".ccache",
                    "key": "ccache-arch-${{ github.sha }}",
                },
            },
        ]

        if cache_steps != expected:
            violations.append("approved cache consumer mismatch")

        if job.get("environment") is not None:
            violations.append("cache consumer uses protected environment")

        permissions = job.get(
            "permissions", document.get("permissions")
        )

        if permissions != {"contents": "read"}:
            violations.append("cache consumer permissions mismatch")

    return violations


class CacheAuthorityTests(unittest.TestCase):

    def test_all_workflow_cache_authority(self):
        root = Path(__file__).resolve().parents[2]
        directory = root / ".github/workflows"

        paths = sorted(
            path for path in directory.iterdir()
            if path.suffix in {".yml", ".yaml"}
        )

        self.assertTrue(paths)

        for path in paths:
            with self.subTest(workflow=path.name):
                document = load_workflow(path.read_text())

                self.assertEqual(
                    cache_authority_violations(
                        path.name, document
                    ),
                    [],
                )

    def test_default_cache_denial_accepted(self):
        document = {
            "cache-mode": "none",
            "jobs": {"test": {"steps": []}},
        }

        self.assertEqual(
            cache_authority_violations("fixture.yml", document),
            [],
        )

    def test_missing_or_invalid_cache_mode_rejected(self):
        for mode in (None, "read", "write", True, [], {}):
            with self.subTest(mode=mode):
                document = {
                    "jobs": {"test": {"steps": []}},
                }

                if mode is not None:
                    document["cache-mode"] = mode

                self.assertTrue(
                    cache_authority_violations(
                        "fixture.yml", document
                    )
                )

    def test_unauthorized_job_overrides_rejected(self):
        for mode in ("none", "read", "write", True, None):
            with self.subTest(mode=mode):
                document = {
                    "cache-mode": "none",
                    "jobs": {
                        "publish": {
                            "cache-mode": mode,
                            "steps": [],
                        },
                    },
                }

                self.assertTrue(
                    cache_authority_violations(
                        "fixture.yml", document
                    )
                )

    def test_unauthorized_cache_consumers_rejected(self):
        for action in (
            "actions/cache@v4",
            "actions/cache/restore@v4",
            "actions/cache/save@v4",
            "Actions/Cache@v4",
        ):
            with self.subTest(action=action):
                document = {
                    "cache-mode": "none",
                    "jobs": {
                        "build-fedora": {
                            "steps": [{"uses": action}],
                        },
                    },
                }

                self.assertTrue(
                    cache_authority_violations(
                        "ci.yml", document
                    )
                )

    def test_approved_cache_exception_cannot_expand(self):
        import copy

        if CACHE_WRITE_EXCEPTION is None:
            return

        root = Path(__file__).resolve().parents[2]

        name, job = CACHE_WRITE_EXCEPTION

        document = load_workflow(
            (root / ".github/workflows" / name).read_text()
        )

        self.assertEqual(
            cache_authority_violations(name, document),
            [],
        )

        for mutation in (
            "missing-mode",
            "protected-environment",
            "write-permission",
            "unconditional-save",
            "foreign-cache-key",
        ):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(document)
                target = changed["jobs"][job]

                if mutation == "missing-mode":
                    del target["cache-mode"]

                elif mutation == "protected-environment":
                    target["environment"] = "protected"

                elif mutation == "write-permission":
                    target["permissions"] = {"contents": "write"}

                else:
                    save = next(
                        step for step in target["steps"]
                        if step.get("name") == "Save ccache"
                    )

                    if mutation == "unconditional-save":
                        del save["if"]
                    else:
                        save["with"]["key"] = "foreign-cache"

                self.assertTrue(
                    cache_authority_violations(name, changed)
                )


if __name__ == "__main__":
    unittest.main()
