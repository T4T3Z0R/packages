"""Qualify the sealed W02-C rolling predecessor with the job's read token."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/package-pipeline"))
from github_validation_history import github_api
from live_publication import REPOSITORY, collect, compare_versions, digest_json, require
from package_release_contract import SUPPORTED

PRODUCTION = "154947b58380af8e309cafd454484d2e8988966f"
# Canonical release/asset projection of the sealed W02-C inventory.
EXPECTED = "acea9cea51a0e66fc82f2851dd9f58aaadcc32ade1c0c1b5241c482a35309709"
NOCTALIA_CANDIDATE = "5.6.0.custom.751bff55-2"


def require_baseline():
    branch = github_api(f"repos/{REPOSITORY}/branches/main")
    require(branch.get("name") == "main" and branch["commit"]["sha"] == PRODUCTION,
            "Production baseline changed")


def main():
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_JOB") == "production-inventory"
            and os.environ.get("GH_TOKEN"), "Expected the read-only inventory job")
    require_baseline()
    with tempfile.TemporaryDirectory(prefix="w02-live-inventory-") as temp:
        release, packages = collect(ROOT, Path(temp), expected_digest=EXPECTED)
    require_baseline()
    require(len(packages) == 28 and set(SUPPORTED) <= packages.keys(),
            "Verified package inventory differs from observed inventory")
    predecessor = packages["noctalia-custom"]["version"]
    order = compare_versions(NOCTALIA_CANDIDATE, predecessor)
    print(json.dumps({
        "qualification_revision": os.environ["GITHUB_SHA"],
        "production": PRODUCTION, "release_id": release["release_id"],
        "snapshot": digest_json(release), "assets": len(release["assets"]),
        "packages": packages, "noctalia_unsigned_w01_version": NOCTALIA_CANDIDATE,
        "noctalia_live_version": predecessor, "noctalia_vercmp": order,
        "noctalia_ordinary_version_advances": order > 0,
    }, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Production inventory qualification refused: {exc}") from None
