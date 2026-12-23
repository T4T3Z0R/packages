#!/usr/bin/env python3
"""Report eligible upstream updates. Never select, build or publish."""

import argparse
import json
import os
import subprocess
import tempfile
from functools import lru_cache
from http.client import HTTPException
from pathlib import Path

import check_upstream
import discover_upstream
import resolve_candidate

GIT_FETCH_TIMEOUT = 120


def git_ancestry(upstream, selected, candidate):
    """Verify ancestry using full Git history without downloading blobs."""
    with tempfile.TemporaryDirectory(prefix="package-upstream-") as tmp:
        repo = Path(tmp) / "upstream"
        repo.mkdir()

        subprocess.run(
            ["git", "-C", str(repo), "init", "-q"],
            check=True,
            timeout=10,
        )
        subprocess.run(
            [
                "git", "-C", str(repo), "remote", "add",
                "origin", f"https://github.com/{upstream}.git",
            ],
            check=True,
            timeout=10,
        )
        subprocess.run(
            [
                "git", "-C", str(repo), "fetch", "--quiet",
                "--filter=blob:none", "--no-tags", "origin",
                selected, candidate,
            ],
            check=True,
            timeout=GIT_FETCH_TIMEOUT,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
        return resolve_candidate.descendant_of(
            selected, candidate, repo
        )


def report(manifest, *, package=None, fetch=None,
           ancestry_check=git_ancestry, isolate_failures=False):
    """Evaluate approved entries, optionally restricted to one approved family."""
    entries = manifest["packages"]
    if package is not None:
        if package not in entries or entries[package]["status"] != "approved":
            raise ValueError("Unknown or unapproved discovery family")
        entries = {package: entries[package]}

    fetcher = (
        discover_upstream.fetch_json
        if fetch is None else fetch
    )
    cached_fetch = lru_cache(maxsize=None)(fetcher)

    results = []

    for name, config in sorted(entries.items()):
        if config["status"] != "approved":
            continue

        if config["auto_publish"] is not False:
            raise ValueError(
                f"{name}: automatic publication must remain disabled"
            )

        try:
            ancestry = None

            if config["release_policy"] == "development-commit":
                discovery = discover_upstream.discover(
                    name, config, fetch=cached_fetch
                )
                candidate = discovery["candidate"]
                ancestry = lambda old, new, c=config: ancestry_check(
                    c["upstream"], old, new
                )

                # An unchanged commit needs no Git history download.
                if candidate == config["source_ref"]:
                    ancestry = None

            decision = check_upstream.check(
                name,
                config,
                fetch=cached_fetch,
                ancestry=ancestry,
            )
        except (ValueError, OSError, RuntimeError,
                subprocess.SubprocessError, HTTPException) as exc:
            if not isolate_failures:
                raise

            # No candidate was verified. Keep the selected reference
            # as a non-actionable placeholder, never as a proposal.
            decision = {
                "package": name,
                "upstream": config["upstream"],
                "policy": config["release_policy"],
                "selected": config["source_ref"],
                "candidate": config["source_ref"],
                "channel": "discovery-error",
                "status": "blocked",
                "reason": "discovery-error",
                "error_type": type(exc).__name__,
            }

        results.append(decision)

    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--manifest",
        type=Path,
        default=discover_upstream.DEFAULT_MANIFEST,
    )
    parser.add_argument("--package", help="Restrict discovery to one approved family")
    parser.add_argument("--isolate-failures", action="store_true",
                        help="Record failed families as blocked")
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text())
    results = report(manifest, package=args.package,
                     isolate_failures=args.isolate_failures)

    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
