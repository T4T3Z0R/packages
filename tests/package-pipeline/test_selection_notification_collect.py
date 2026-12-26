import base64
import copy
import hashlib
import json
import sys
import unittest

from pathlib import Path
from unittest.mock import Mock
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "scripts/package-pipeline")
)

from candidate_selection_pr_writer import render
from candidate_selection_handoff import plan as handoff_plan

from selection_notification_collect import (
    blob_text, collect, endpoint, tree_entries,
)

from test_selection_pr_eligibility import fixture

MANIFEST = "arch/packages/manifest.json"


def git_digest(raw):
    return hashlib.sha1(
        f"blob {len(raw)}\0".encode() + raw
    ).hexdigest()


class SyntheticRepository:
    def __init__(self, package="yazi"):
        self.data = fixture()
        self.pr = self.data["pr"]
        self.issue = self.data["issue"]
        self.run = self.data["run"]
        self.jobs = self.data["jobs"]
        self.history = self.data["events"]

        self.base = self.data["main"]
        self.head = self.data["branch_head"]

        self.package = package

        self.before_text = (ROOT / MANIFEST).read_text()
        self.before = json.loads(self.before_text)

        config = self.before["packages"][package]
        self.selected = config["source_ref"]
        self.candidate = (
            "v9.9.9" if package == "yazi" else "c" * 40
        )
        self.branch = f"source-selection/issue-72-{package}"

        self.pr["head"]["ref"] = self.branch
        self.pr["title"] = (
            f"Select {package} candidate {self.candidate}"
        )

        self.pr["body"] = "\n".join((
            "<!-- t4t3z0r:source-selection:v1 "
            f"issue=72 package={package} "
            f"candidate={self.candidate} -->",
            "Review issue: #72",
            f"- Package: `{package}`",
            f"- Previously selected: `{self.selected}`",
            f"- Proposed source: `{self.candidate}`",
        ))

        self.issue["title"] = (
            f"Package candidate: {package} @ {self.candidate}"
        )

        self.issue["body"] = "\n".join((
            "<!-- t4t3z0r:candidate-alert:v1 -->",
            f"- Package: `{package}`",
            f"- Selected: `{self.selected}`",
            f"- Candidate: `{self.candidate}`",
        ))

        self.run["head_branch"] = self.branch

        self.upstream = [{
            "package": package,
            "status": "update",
            "selected": self.selected,
            "candidate": self.candidate,
        }]

        self.event = {
            "action": "labeled",
            "repository": {
                "full_name": "T4T3Z0R/packages",
            },
            "sender": {"login": "T4T3Z0R"},
            "label": {"name": "candidate:approved"},
            "issue": self.issue,
        }

        decision = handoff_plan(
            self.event, self.issue, self.upstream,
            [], self.before,
        )

        self.old_files = {MANIFEST: self.before_text}

        if package == "yazi":
            recipe = config["recipe"]

            self.resolved = {
                "package": package,
                "candidate": self.candidate,
                "pkgver": "9.9.9",
                "sha256": "d" * 64,
            }

            source = (ROOT / recipe).read_text()

            after, _, proposed = render(
                self.before_text,
                decision,
                recipe_source=source,
                metadata=self.resolved,
                compare=lambda a, b: -1,
            )

            self.old_files[recipe] = source
            self.new_files = {
                MANIFEST: after,
                recipe: proposed,
            }

            self.pr["changed_files"] = 2
        else:
            after, _ = render(
                self.before_text,
                decision,
                compare=lambda a, b: -1,
            )

            self.resolved = None
            self.new_files = {MANIFEST: after}
            self.pr["changed_files"] = 1

        self.old_tree_id = "1" * 40
        self.new_tree_id = "2" * 40

        self.blobs = {}
        self.calls = []

        self.discovery = Mock(return_value=self.upstream)
        self.metadata = Mock(return_value=self.resolved)

        self.truncated = False
        self.branch_head = self.head
        self.current_main = self.base
        self.runs = [self.run]

    def tree(self, digest, files):
        entries = []

        for path, text in files.items():
            raw = text.encode()
            sha = git_digest(raw)

            self.blobs[sha] = {
                "sha": sha,
                "size": len(raw),
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
            }

            entries.append({
                "path": path,
                "type": "blob",
                "mode": "100644",
                "sha": sha,
            })

        return {
            "sha": digest,
            "truncated": self.truncated,
            "tree": entries,
        }

    def read(self, target):
        self.calls.append(target)

        path = urlsplit(target).path

        if path == endpoint("git/ref/heads/main"):
            result = {
                "ref": "refs/heads/main",
                "object": {
                    "type": "commit",
                    "sha": self.current_main,
                },
            }
        elif path == endpoint(
            "git/ref/heads/" + self.branch
        ):
            result = {
                "ref": "refs/heads/" + self.branch,
                "object": {
                    "type": "commit",
                    "sha": self.branch_head,
                },
            }
        elif path == endpoint("pulls/74"):
            result = self.pr
        elif path == endpoint("issues/72"):
            result = self.issue
        elif path == endpoint("issues/72/events"):
            result = self.history
        elif path == endpoint(
            "git/commits/" + self.base
        ):
            result = {
                "sha": self.base,
                "tree": {"sha": self.old_tree_id},
                "parents": [],
            }
        elif path == endpoint(
            "git/commits/" + self.head
        ):
            result = {
                "sha": self.head,
                "tree": {"sha": self.new_tree_id},
                "parents": [{"sha": self.base}],
            }
        elif path == endpoint(
            "git/trees/" + self.old_tree_id
        ):
            result = self.tree(
                self.old_tree_id, self.old_files
            )
        elif path == endpoint(
            "git/trees/" + self.new_tree_id
        ):
            result = self.tree(
                self.new_tree_id, self.new_files
            )
        elif path.startswith(endpoint("git/blobs/")):
            result = self.blobs[path.rsplit("/", 1)[1]]
        elif path == endpoint(
            "actions/workflows/418683869/runs"
        ):
            result = {
                "total_count": len(self.runs),
                "workflow_runs": self.runs,
            }
        elif path == endpoint(
            f"actions/runs/{self.run['id']}"
        ):
            result = self.run
        elif path == endpoint(
            f"actions/runs/{self.run['id']}/jobs"
        ):
            result = self.jobs
        else:
            raise AssertionError(target)

        return copy.deepcopy(result)

    def collect(self):
        return collect(
            74, self.base,
            read=self.read,
            discovery=self.discovery,
            metadata=self.metadata,
            compare=lambda a, b: -1,
        )


class CollectorTests(unittest.TestCase):
    def test_fixed_recipe_reconstructed(self):
        repo = SyntheticRepository()

        result = repo.collect()

        self.assertIsNotNone(result)
        self.assertEqual(result["package"], "yazi")
        self.assertEqual(result["head"], repo.head)
        self.assertEqual(result["candidate"], "v9.9.9")

        repo.metadata.assert_called_once()

    def test_generated_recipe_reconstructed(self):
        repo = SyntheticRepository("gameshell")

        result = repo.collect()

        self.assertIsNotNone(result)
        self.assertEqual(result["package"], "gameshell")

        repo.metadata.assert_not_called()

    def test_closed_pr_stops_before_expensive_reads(self):
        repo = SyntheticRepository()
        repo.pr["state"] = "closed"

        self.assertIsNone(repo.collect())

        repo.discovery.assert_not_called()
        repo.metadata.assert_not_called()

        self.assertEqual(len(repo.calls), 2)

    def test_newer_failed_ci_not_hidden(self):
        repo = SyntheticRepository()
        repo.run["conclusion"] = "failure"

        self.assertIsNone(repo.collect())

        repo.metadata.assert_not_called()

    def test_empty_ci_history(self):
        repo = SyntheticRepository()
        repo.runs = []

        self.assertIsNone(repo.collect())
        repo.discovery.assert_not_called()

    def test_changed_head(self):
        repo = SyntheticRepository()
        repo.branch_head = "f" * 40

        self.assertIsNone(repo.collect())
        repo.discovery.assert_not_called()

    def test_truncated_tree_fails_closed(self):
        repo = SyntheticRepository()
        repo.truncated = True

        with self.assertRaisesRegex(
            ValueError, "Incomplete Git tree"
        ):
            repo.collect()

    def test_unrelated_path_rejected(self):
        repo = SyntheticRepository()
        repo.new_files["unexpected.py"] = "untrusted data"

        self.assertIsNone(repo.collect())
        repo.metadata.assert_not_called()

    def test_recipe_tampering_rejected(self):
        repo = SyntheticRepository()

        repo.new_files["arch/yazi/PKGBUILD"] += (
            "\n# unauthorized recipe change\n"
        )

        with self.assertRaisesRegex(
            ValueError, "recipe differs"
        ):
            repo.collect()

    def test_manifest_reformat_rejected(self):
        repo = SyntheticRepository()

        repo.new_files[MANIFEST] = json.dumps(
            json.loads(repo.new_files[MANIFEST])
        )

        with self.assertRaisesRegex(
            ValueError, "manifest differs"
        ):
            repo.collect()

    def test_upstream_superseded(self):
        repo = SyntheticRepository()

        repo.upstream[0]["candidate"] = "v10.0.0"

        self.assertIsNone(repo.collect())
        repo.metadata.assert_not_called()

    def test_main_advances_during_resolution(self):
        repo = SyntheticRepository()

        def resolve(*args):
            repo.current_main = "f" * 40
            return repo.resolved

        repo.metadata.side_effect = resolve

        with self.assertRaisesRegex(
            ValueError, "main advanced"
        ):
            repo.collect()

    def test_approval_revoked_during_resolution(self):
        repo = SyntheticRepository()

        def resolve(*args):
            repo.issue["labels"] = []
            return repo.resolved

        repo.metadata.side_effect = resolve

        self.assertIsNone(repo.collect())

    def test_pr_closed_during_resolution(self):
        repo = SyntheticRepository()

        def resolve(*args):
            repo.pr["state"] = "closed"
            return repo.resolved

        repo.metadata.side_effect = resolve

        self.assertIsNone(repo.collect())

    def test_blob_digest_mismatch(self):
        repo = SyntheticRepository()

        tree = tree_entries(
            repo.read,
            {"tree": {"sha": repo.old_tree_id}},
        )

        digest = tree[MANIFEST][2]

        repo.blobs[digest]["content"] = (
            base64.b64encode(b"x" * len(
                repo.before_text.encode()
            )).decode()
        )

        with self.assertRaisesRegex(
            ValueError, "^Git blob identity mismatch$"
        ):
            blob_text(repo.read, tree, MANIFEST)


if __name__ == "__main__":
    unittest.main()
