import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from selection_ci_qualification import (
    BRANCH,
    REPOSITORY,
    REPOSITORY_ID,
    REQUIRED_STEPS,
    WORKFLOW_ID,
    WORKFLOW_PATH,
    qualified,
)

HEAD = "a" * 40
SELECTION_BRANCH = "source-selection/issue-72-noctalia-custom"


def fixture():
    repository = {
        "id": REPOSITORY_ID,
        "full_name": REPOSITORY,
    }

    actor = {"login": "github-actions[bot]"}

    run = {
        "id": 1001,
        "workflow_id": WORKFLOW_ID,
        "path": WORKFLOW_PATH,
        "name": "Test shared package pipeline",
        "repository": copy.deepcopy(repository),
        "head_repository": copy.deepcopy(repository),
        "event": "workflow_dispatch",
        "run_attempt": 1,
        "head_branch": SELECTION_BRANCH,
        "head_sha": HEAD,
        "status": "completed",
        "conclusion": "success",
        "actor": copy.deepcopy(actor),
        "triggering_actor": copy.deepcopy(actor),
        "pull_requests": [],
    }

    job = {
        "id": 2001,
        "run_id": run["id"],
        "run_attempt": 1,
        "head_sha": HEAD,
        "name": "Validate package pipeline",
        "status": "completed",
        "conclusion": "success",
        "steps": [
            {
                "name": name,
                "status": "completed",
                "conclusion": "success",
            }
            for name in sorted(REQUIRED_STEPS)
        ],
    }

    return run, {"total_count": 1, "jobs": [job]}


def verify(run, jobs, *, head=HEAD, branch=SELECTION_BRANCH):
    return qualified(
        run, jobs, head=head, branch=branch
    )


class SelectionCIQualificationTests(unittest.TestCase):
    def test_exact_guarded_dispatch(self):
        self.assertTrue(verify(*fixture()))

    def test_owner_dispatch(self):
        run, jobs = fixture()
        run["actor"]["login"] = "T4T3Z0R"
        run["triggering_actor"]["login"] = "T4T3Z0R"
        self.assertTrue(verify(run, jobs))

    def test_invalid_run_identity(self):
        mutations = {
            "id": True,
            "workflow_id": 999,
            "path": ".github/workflows/other.yml",
            "name": "Unrelated CI",
            "repository": {},
            "head_repository": {
                "id": 999,
                "full_name": "external/packages",
            },
            "event": "pull_request",
            "run_attempt": 2,
            "head_branch": "main",
            "head_sha": "b" * 40,
            "status": "in_progress",
            "conclusion": "failure",
            "actor": {"login": "external-user"},
            "triggering_actor": {"login": "external-user"},
        }

        for field, value in mutations.items():
            with self.subTest(field=field):
                run, jobs = fixture()
                run[field] = value
                self.assertFalse(verify(run, jobs))

    def test_invalid_job_identity(self):
        mutations = {
            "id": 0,
            "run_id": 999,
            "run_attempt": 2,
            "head_sha": "b" * 40,
            "name": "Unrelated job",
            "status": "queued",
            "conclusion": "skipped",
        }

        for field, value in mutations.items():
            with self.subTest(field=field):
                run, jobs = fixture()
                jobs["jobs"][0][field] = value
                self.assertFalse(verify(run, jobs))

    def test_empty_job_run(self):
        run, _ = fixture()

        self.assertFalse(verify(run, {
            "total_count": 0,
            "jobs": [],
        }))

    def test_incomplete_job_collection(self):
        run, jobs = fixture()
        jobs["total_count"] = 2
        self.assertFalse(verify(run, jobs))

    def test_missing_required_step(self):
        for name in REQUIRED_STEPS:
            with self.subTest(step=name):
                run, jobs = fixture()

                jobs["jobs"][0]["steps"] = [
                    step
                    for step in jobs["jobs"][0]["steps"]
                    if step["name"] != name
                ]

                self.assertFalse(verify(run, jobs))

    def test_unsuccessful_required_step(self):
        for name in REQUIRED_STEPS:
            for conclusion in (
                "failure", "skipped", "cancelled", None
            ):
                with self.subTest(
                    step=name, conclusion=conclusion
                ):
                    run, jobs = fixture()

                    for step in jobs["jobs"][0]["steps"]:
                        if step["name"] == name:
                            step["conclusion"] = conclusion

                    self.assertFalse(verify(run, jobs))

    def test_duplicate_steps(self):
        run, jobs = fixture()
        steps = jobs["jobs"][0]["steps"]
        steps.append(copy.deepcopy(steps[0]))

        self.assertFalse(verify(run, jobs))

    def test_stale_head(self):
        self.assertFalse(
            verify(*fixture(), head="b" * 40)
        )

    def test_wrong_branch(self):
        self.assertFalse(
            verify(
                *fixture(),
                branch="source-selection/issue-73-noctalia-custom",
            )
        )

    def test_new_exact_head_can_qualify(self):
        run, jobs = fixture()
        changed = "b" * 40

        run["head_sha"] = changed
        jobs["jobs"][0]["head_sha"] = changed

        self.assertFalse(verify(run, jobs))

        self.assertTrue(
            verify(run, jobs, head=changed)
        )

    def test_malformed_inputs(self):
        for run, jobs in (
            (None, None),
            ({}, {}),
            ([], []),
        ):
            self.assertFalse(verify(run, jobs))

    def test_invalid_ref_syntax(self):
        self.assertFalse(BRANCH.fullmatch("main"))

        self.assertFalse(
            verify(*fixture(), head="not-a-sha")
        )


if __name__ == "__main__":
    unittest.main()
