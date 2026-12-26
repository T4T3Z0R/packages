#!/usr/bin/env python3
"""Verify selected upstream source against an existing PKGBUILD."""

import argparse
import hashlib
import json
import re
from pathlib import Path

import xfce_source
import mate_source

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "arch/packages/manifest.json"


def assignment(source, variable):
    """Read one literal shell assignment, never execute shell code."""
    pattern = re.compile(
        rf"^{re.escape(variable)}=([^\s#]+)\s*$",
        re.MULTILINE,
    )
    matches = pattern.findall(source)
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one literal {variable} assignment"
        )
    return matches[0]


# Temporary M17 Ghostty stable backport.
# Upstream: b3210e27a30ea69bbf490397411f1104ad8fc892
# Retirement requires verified upstream inclusion and separate review.
GHOSTTY_BACKPORT_NAME = "ghostty-clear-screen.patch"
GHOSTTY_BACKPORT_SHA256 = 'e698770859b82ebc920a77cfce3b5a2f38b6eea5ee2a51dd2a7d9dad257cfdc9'
GHOSTTY_BACKPORT_RECIPE_SHA256 = 'a89f5ef4d3d5ef4fb8c8536468260126c1ea4f24c5938b4d6e587150b9d6f43f'


def ghostty_backport_active(source):
    """Recognize the temporary backport or an incomplete removal."""
    if GHOSTTY_BACKPORT_NAME in source:
        return True

    version = assignment(source, "pkgver")
    release = assignment(source, "pkgrel")

    return (
        version == "1.4.0"
        and re.fullmatch(r"[1-9][0-9]*", release) is not None
        and int(release) >= 2
    )


def verify_ghostty_backport(source, path, config):
    """Permit only the exact reviewed M17 recipe and patch bytes."""
    if (
        config.get("upstream") != "ghostty-org/ghostty"
        or config.get("source_ref") != "v1.4.0"
        or config.get("release_policy") != "stable-git-tag"
        or config.get("auto_publish") is not False
        or assignment(source, "pkgver") != "1.4.0"
        or assignment(source, "pkgrel") != "2"
    ):
        raise ValueError("Ghostty: unexpected backport identity")

    if (
        path.is_symlink()
        or hashlib.sha256(path.read_bytes()).hexdigest()
        != GHOSTTY_BACKPORT_RECIPE_SHA256
    ):
        raise ValueError("Ghostty: unapproved backport recipe bytes")

    patch_files = {
        item.name
        for item in path.parent.iterdir()
        if item.suffix.lower() in (".patch", ".diff")
    }

    if patch_files != {GHOSTTY_BACKPORT_NAME}:
        raise ValueError("Ghostty: unexpected backport patch inventory")

    patch = path.parent / GHOSTTY_BACKPORT_NAME

    if patch.is_symlink() or not patch.is_file():
        raise ValueError("Ghostty: invalid local backport patch")

    if (
        hashlib.sha256(patch.read_bytes()).hexdigest()
        != GHOSTTY_BACKPORT_SHA256
    ):
        raise ValueError("Ghostty: backport patch checksum mismatch")


def verify(name, config, root=ROOT):
    if config["status"] != "approved":
        raise ValueError(f"{name}: package is not approved")

    recipe = config["recipe"]
    if recipe != f"arch/{name}/PKGBUILD":
        raise ValueError(
            f"{name}: fixed PKGBUILD required for this validator"
        )

    path = root / recipe
    if not path.is_file():
        raise ValueError(f"{name}: recipe is missing")

    source = path.read_text()
    policy = config["release_policy"]
    selected = config["source_ref"]

    if name == mate_source.PACKAGE and policy != mate_source.POLICY:
        raise ValueError("Engrampa requires the MATE source policy")

    if policy == mate_source.POLICY:
        expected = mate_source.validate_source(
            name, config["upstream"], selected
        )
        actual = assignment(source, "pkgver")
        field = "pkgver"
    elif policy == xfce_source.POLICY:
        expected = xfce_source.validate_source(
            name, config["upstream"], selected
        )
        actual = assignment(source, "pkgver")
        field = "pkgver"
    elif policy in ("stable-tag", "stable-git-tag", "pinned-tag"):
        expected = selected.removeprefix("v")
        actual = assignment(source, "pkgver")
        field = "pkgver"
    elif policy in ("development-commit", "pinned-commit"):
        if not re.fullmatch(r"[0-9a-f]{40}", selected):
            raise ValueError(f"{name}: invalid selected commit")
        expected = selected
        actual = assignment(source, "_commit")
        field = "_commit"
    else:
        raise ValueError(f"{name}: unsupported release policy")

    if actual != expected:
        raise ValueError(
            f"{name}: {field} mismatch: "
            f"manifest={expected}, recipe={actual}"
        )

    if name == mate_source.PACKAGE:
        if assignment(source, "pkgname") != name:
            raise ValueError("Engrampa: unexpected package identity")

        mate_source.verify_patch(source, path.parent)

    if name == "ghostty" and (
        ghostty_backport_active(source)
        or any(
            item.suffix.lower() in (".patch", ".diff")
            for item in path.parent.iterdir()
        )
    ):
        verify_ghostty_backport(source, path, config)

    elif name in ("ghostty", "yazi", "broot", "thunar", "mousepad"):
        pinned = re.findall(
            r"^sha256sums=\('[0-9a-f]{64}'\)$",
            source, re.MULTILINE
        )
        declarations = re.findall(
            r"^[ \t]*sha256sums[ \t]*=",
            source, re.MULTILINE
        )
        if len(pinned) != 1 or len(declarations) != 1:
            raise ValueError(
                f"{name}: expected one literal pinned SHA-256 checksum"
            )

    if name in xfce_source.UPSTREAMS:
        upstream = xfce_source.UPSTREAMS[name]

        if (
            policy != xfce_source.POLICY
            or config["upstream"] != upstream
            or selected != name + "-" + actual
        ):
            raise ValueError(f"{name}: unexpected source policy")

        expected_source = (
            f'source=("git+{upstream}#tag=$pkgname-$pkgver")'
        )

        declarations = [
            line for line in source.splitlines()
            if line.strip().partition("=")[0].strip() == "source"
        ]

        if (
            declarations != [expected_source]
            or assignment(source, "pkgname") != name
        ):
            raise ValueError(f"{name}: unexpected Git source")

    if name == "broot":
        if (
            config["upstream"] != "Canop/broot"
            or policy != "stable-git-tag"
            or selected != "v" + actual
        ):
            raise ValueError("broot: unexpected source policy")

        expected_source = (
            'source=("https://github.com/Canop/broot/'
            'archive/v$pkgver/$pkgname-v$pkgver.tar.gz")'
        )

        declarations = [
            line for line in source.splitlines()
            if line.strip().partition("=")[0].strip() == "source"
        ]

        if (
            declarations != [expected_source]
            or assignment(source, "pkgname") != "broot"
        ):
            raise ValueError("broot: unexpected archive source")

    if name == "yazi":
        if (
            config["upstream"] != "sxyazi/yazi"
            or policy != "stable-tag"
            or selected != "v" + actual
        ):
            raise ValueError("yazi: unexpected source policy")

        expected_source = (
            'source=("$pkgname-$pkgver.tar.gz::'
            'https://github.com/sxyazi/$pkgname/'
            'archive/v$pkgver.tar.gz")'
        )

        declarations = [
            line for line in source.splitlines()
            if line.strip().partition("=")[0].strip() == "source"
        ]

        if (
            declarations != [expected_source]
            or assignment(source, "pkgname") != "yazi"
        ):
            raise ValueError("yazi: unexpected archive source")

    if name == "moonlight-qt":
        if (
            config["upstream"] != "moonlight-stream/moonlight-qt"
            or policy != "stable-tag"
            or selected != "v" + actual
        ):
            raise ValueError(
                "moonlight-qt: unexpected source policy"
            )

        pinned = re.findall(
            r"^sha512sums=\('[0-9a-f]{128}'\)$",
            source, re.MULTILINE
        )
        declarations = re.findall(
            r"^[ \t]*sha512sums[ \t]*=",
            source, re.MULTILINE
        )
        if len(pinned) != 1 or len(declarations) != 1:
            raise ValueError(
                "moonlight-qt: expected one literal pinned SHA-512 checksum"
            )

    pkgver = assignment(source, "pkgver")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_]*", pkgver):
        raise ValueError(f"{name}: invalid pkgver")

    pkgrel = assignment(source, "pkgrel")
    if not re.fullmatch(r"[1-9][0-9]*", pkgrel):
        raise ValueError(f"{name}: invalid pkgrel")

    return {
        "package": name,
        "source_ref": selected,
        "source_field": field,
        "source_value": actual,
        "pkgver": pkgver,
        "pkgrel": int(pkgrel),
        "recipe": recipe,
        "verified": True,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--package", required=True)
    args = parser.parse_args()

    data = json.loads(args.manifest.read_text())
    config = data["packages"][args.package]
    result = verify(args.package, config, ROOT)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
