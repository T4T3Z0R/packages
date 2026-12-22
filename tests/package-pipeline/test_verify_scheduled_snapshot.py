import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))

from verify_scheduled_snapshot import verify, revalidate, filter_prewrite


MANIFEST = {
    "packages": {
        "ghostty": {
            "status": "approved",
            "auto_publish": False,
            "source_ref": "v1.4.0",
            "release_policy": "stable-git-tag",
            "upstream": "ghostty-org/ghostty",
        },
        "syncthing": {
            "status": "approved",
            "auto_publish": False,
            "source_ref": "v2.1.7",
            "release_policy": "stable-tag",
            "upstream": "syncthing/syncthing",
        },
        "yazi": {"status": "candidate"},
    }
}

REPORT = [
    {
        "package": "ghostty",
        "status": "update",
        "selected": "v1.4.0",
        "candidate": "v1.5.0",
        "policy": "stable-git-tag",
        "upstream": "ghostty-org/ghostty",
    },
    {
        "package": "syncthing",
        "status": "unchanged",
        "selected": "v2.1.7",
        "candidate": "v2.1.7",
        "policy": "stable-tag",
        "upstream": "syncthing/syncthing",
    },
]


class SnapshotTests(unittest.TestCase):
    def test_identical_snapshots(self):
        self.assertEqual(
            verify(MANIFEST, REPORT, copy.deepcopy(REPORT)), 2
        )

    def test_candidate_changes(self):
        fresh = copy.deepcopy(REPORT)
        fresh[0]["candidate"] = "v1.6.0"
        with self.assertRaisesRegex(ValueError, "Upstream changed"):
            verify(MANIFEST, REPORT, fresh)

    def test_status_changes(self):
        fresh = copy.deepcopy(REPORT)
        fresh[0]["status"] = "blocked"
        with self.assertRaisesRegex(ValueError, "Upstream changed"):
            verify(MANIFEST, REPORT, fresh)

    def test_missing_package(self):
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            verify(MANIFEST, REPORT, REPORT[:1])

    def test_duplicate_package(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            verify(MANIFEST, REPORT, REPORT + [REPORT[0]])

    def test_unapproved_package(self):
        bad = copy.deepcopy(REPORT)
        bad[0]["package"] = "yazi"
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            verify(MANIFEST, REPORT, bad)

    def test_manifest_source_mismatch(self):
        bad = copy.deepcopy(MANIFEST)
        bad["packages"]["ghostty"]["source_ref"] = "v1.3.0"
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            verify(bad, REPORT, REPORT)

    def test_publication_policy_fails_closed(self):
        bad = copy.deepcopy(MANIFEST)
        bad["packages"]["ghostty"]["auto_publish"] = True
        with self.assertRaisesRegex(ValueError, "publication"):
            verify(bad, REPORT, REPORT)


    def mixed_report(self):
        manifest = copy.deepcopy(MANIFEST)
        report = copy.deepcopy(REPORT)

        report[1].update(status="update", candidate="v2.1.8")

        for name, status in (("yazi", "blocked"), ("broot", "unchanged")):
            config = copy.deepcopy(manifest["packages"]["ghostty"])
            config["upstream"] = f"example/{name}"
            manifest["packages"][name] = config

            row = {
                **report[0],
                "package": name,
                "upstream": config["upstream"],
                "status": status,
                "candidate": config["source_ref"],
            }
            if status == "blocked":
                row["reason"] = "discovery-error"
            report.append(row)

        return manifest, report

    def test_revalidate_mixed_family_failure_stale_and_valid(self):
        manifest, earlier = self.mixed_report()
        calls = []

        def discover(registry, *, package, isolate_failures):
            self.assertTrue(isolate_failures)
            calls.append(package)
            row = copy.deepcopy(next(
                item for item in earlier if item["package"] == package
            ))
            if package == "syncthing":
                row["candidate"] = "v2.1.9"
            return [row]

        eligible, evidence = revalidate(
            manifest, earlier, discover=discover,
        )

        self.assertEqual(calls, ["ghostty", "syncthing"])
        self.assertEqual(eligible, [earlier[0]])
        self.assertEqual(
            [row["outcome"] for row in evidence],
            ["eligible", "stale"],
        )

    def test_revalidate_fresh_failure_excludes_candidate(self):
        failed = {
            **REPORT[0],
            "status": "blocked",
            "candidate": REPORT[0]["selected"],
            "reason": "discovery-error",
        }
        eligible, evidence = revalidate(
            MANIFEST, REPORT,
            discover=lambda *args, **kwargs: [failed],
        )
        self.assertEqual(eligible, [])
        self.assertEqual(evidence[0]["outcome"], "discovery-error")

    def test_revalidate_rejects_incomplete_original_before_reads(self):
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            revalidate(
                MANIFEST, REPORT[:1],
                discover=lambda *args, **kwargs: self.fail(
                    "Unexpected upstream read"
                ),
            )

    def test_revalidate_rejects_wrong_fresh_family(self):
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            revalidate(
                MANIFEST, REPORT,
                discover=lambda *args, **kwargs: [REPORT[1]],
            )

    def test_prewrite_filter_preserves_complete_identity_checks(self):
        manifest, earlier = self.mixed_report()
        before = [
            {"package": row["package"], "candidate": row["candidate"],
             "action": "create", "issue_number": None}
            for row in earlier if row["status"] == "update"
        ]

        self.assertEqual(
            filter_prewrite(manifest, earlier, [earlier[0]], before),
            [before[0]],
        )

        with self.assertRaisesRegex(ValueError, "Incomplete"):
            filter_prewrite(manifest, earlier, [earlier[0]], before[:1])

        with self.assertRaisesRegex(ValueError, "Duplicate"):
            filter_prewrite(
                manifest, earlier, [earlier[0]], before + [before[0]],
            )

        changed = {**earlier[0], "candidate": "v9.0.0"}
        with self.assertRaisesRegex(ValueError, "changed"):
            filter_prewrite(manifest, earlier, [changed], before)


if __name__ == "__main__":
    unittest.main()
