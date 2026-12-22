#!/usr/bin/env python3
"""Require unsigned manual validation to build the manifest-selected source."""
import argparse
import base64
import json
import re
from pathlib import Path

from package_release_contract import TEMPLATE_PACKAGES

DEFAULT_MANIFEST = Path(__file__).resolve().parents[2] / "arch/packages/manifest.json"

SHA = re.compile(r"[0-9a-f]{40}\Z")
BASE_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){2,3}\Z")
GREETER = "noctalia-greeter-t4t3z0r"
GREETER_TAG = re.compile(r"v[0-9]+(?:\.[0-9]+){2,3}\Z")
VERSION_FIELDS = ("version_base", "version_base_commit")
TAG_FIELDS = ("source_tag_object", "source_commit")
NOCTALIA = "noctalia-custom"
VERSION_SEQUENCE = "version_sequence"
# A nine-digit numeric run sorts above every legacy eight-character SHA suffix.
FIRST_SEQUENCE = 100_000_000
MAX_SEQUENCE = 999_999_999
SOURCE_METADATA = {
    "noctalia-custom": VERSION_FIELDS,
    "gameshell": VERSION_FIELDS,
    GREETER: TAG_FIELDS,
}


def metadata_fields(package):
    fields = SOURCE_METADATA.get(package, ())
    return fields + ((VERSION_SEQUENCE,) if package == NOCTALIA else ())


def base_components(version):
    # Stable upstream versions have canonical decimal components. Preserve
    # historical manifest interpretation; require this format for new selections.
    if not isinstance(version, str) or not re.fullmatch(
        r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2,3}", version
    ):
        raise ValueError("Invalid canonical Noctalia base version")
    return tuple(map(int, version.split(".")))


def validate_metadata(package, config):
    for field in SOURCE_METADATA.get(package, ()):
        pattern = BASE_VERSION if field == "version_base" else SHA
        value = config.get(field)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ValueError(f"{package}: invalid {field}")
    if package == NOCTALIA and VERSION_SEQUENCE in config:
        sequence = config[VERSION_SEQUENCE]
        if type(sequence) is not int or not FIRST_SEQUENCE <= sequence <= MAX_SEQUENCE:
            raise ValueError("noctalia-custom: invalid version_sequence")
        base_components(config["version_base"])


def selection(manifest, package, source):
    if package not in TEMPLATE_PACKAGES:
        raise ValueError("Unsupported generated-recipe package")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("packages"), dict):
        raise ValueError("Malformed manifest")
    config = manifest["packages"].get(package)
    if not isinstance(config, dict) or config.get("status") != "approved":
        raise ValueError("Package not approved")
    if config.get("auto_publish") is not False:
        raise ValueError("Automatic publication forbidden")
    expected = config.get("source_ref")
    if not isinstance(source, str) or not isinstance(expected, str):
        raise ValueError("Invalid source identity")
    pattern = GREETER_TAG if package == GREETER else SHA
    if not pattern.fullmatch(source):
        raise ValueError(f"{package}: invalid source identity")
    if source != expected:
        raise ValueError(f"{package}: source differs from manifest selection")
    validate_metadata(package, config)
    return config


def verify(manifest, package, source, *, tag_object=None, source_commit=None):
    config = selection(manifest, package, source)
    if package == GREETER and (
        tag_object != config["source_tag_object"] or source_commit != config["source_commit"]
    ):
        raise ValueError("Greeter tag object or commit differs from manifest selection")
    return {"package": package, "source": source, "verified": True}


def noctalia_version(config):
    base = config["version_base"]
    short = config["source_ref"][:8]
    if VERSION_SEQUENCE not in config:
        # Retain the exact published and historical version representation.
        return f"{base}.custom.{short}"
    validate_metadata(NOCTALIA, config)
    return f"{base}.custom.{config[VERSION_SEQUENCE]}.g{short}"


def next_noctalia_sequence(config):
    validate_metadata(NOCTALIA, config)
    sequence = config.get(VERSION_SEQUENCE, FIRST_SEQUENCE - 1) + 1
    if sequence > MAX_SEQUENCE:
        raise ValueError("Noctalia version sequence exhausted; owner review required")
    return sequence


def validate_noctalia_transition(previous, proposed):
    validate_metadata(NOCTALIA, previous)
    validate_metadata(NOCTALIA, proposed)
    if proposed.get(VERSION_SEQUENCE) != next_noctalia_sequence(previous):
        raise ValueError("Noctalia source selection requires next version_sequence")
    old = base_components(previous["version_base"])
    new = base_components(proposed["version_base"])
    if new < old:
        raise ValueError("Noctalia upstream base version moved backward")
    if new == old and proposed["version_base_commit"] != previous["version_base_commit"]:
        raise ValueError("Noctalia same-version upstream base changed")


def noctalia_source_metadata(source, fetch):
    """Read exact source VERSION and resolve its upstream release commit.

    All lookups are read-only. The package build separately verifies the
    selected Git objects and ancestry from the checked-out source.
    """
    if not isinstance(source, str) or not SHA.fullmatch(source):
        raise ValueError("Invalid Noctalia source identity")
    fork = "https://api.github.com/repos/T4T3Z0R/noctalia"
    upstream = "https://api.github.com/repos/noctalia-dev/noctalia"

    def version_at(repo, revision):
        record = fetch(f"{repo}/contents/VERSION?ref={revision}")
        if (not isinstance(record, dict) or record.get("path") != "VERSION"
                or record.get("type") != "file" or record.get("encoding") != "base64"
                or not isinstance(record.get("content"), str)):
            raise ValueError("Invalid Noctalia VERSION response")
        try:
            raw = base64.b64decode(record["content"].replace("\n", ""), validate=True)
            version = raw.decode("ascii").removesuffix("\n")
        except (ValueError, UnicodeError) as exc:
            raise ValueError("Invalid Noctalia VERSION contents") from exc
        base_components(version)
        return version

    version = version_at(fork, source)
    tag = f"v{version}"
    ref = fetch(f"{upstream}/git/ref/tags/{tag}")
    obj = ref.get("object") if isinstance(ref, dict) else None
    if (not isinstance(obj, dict) or ref.get("ref") != f"refs/tags/{tag}"
            or not isinstance(obj.get("sha"), str) or not SHA.fullmatch(obj["sha"])):
        raise ValueError("Invalid Noctalia upstream tag ref")
    if obj.get("type") == "tag":
        tag_sha = obj["sha"]
        detail = fetch(f"{upstream}/git/tags/{tag_sha}")
        if (not isinstance(detail, dict) or detail.get("sha") != tag_sha
                or detail.get("tag") != tag):
            raise ValueError("Invalid Noctalia upstream annotated tag")
        obj = detail.get("object")
    if (not isinstance(obj, dict) or obj.get("type") != "commit"
            or not isinstance(obj.get("sha"), str) or not SHA.fullmatch(obj["sha"])):
        raise ValueError("Invalid Noctalia upstream release commit")
    base = obj["sha"]
    if version_at(upstream, base) != version:
        raise ValueError("Noctalia upstream VERSION differs from selected source")
    comparison = fetch(f"{fork}/compare/{base}...{source}?per_page=1")
    if (not isinstance(comparison, dict)
            or comparison.get("status") not in ("ahead", "identical")
            or not isinstance(comparison.get("base_commit"), dict)
            or not isinstance(comparison.get("merge_base_commit"), dict)
            or comparison["base_commit"].get("sha") != base
            or comparison["merge_base_commit"].get("sha") != base
            or (comparison["status"] == "identical") != (source == base)):
        raise ValueError("Noctalia source does not descend from exact upstream release")
    return {"version_base": version, "version_base_commit": base}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", required=True, choices=sorted(TEMPLATE_PACKAGES))
    parser.add_argument("--source")
    parser.add_argument("--tag-object")
    parser.add_argument("--source-commit")
    parser.add_argument("--workflow-env", action="store_true")
    args = parser.parse_args()
    manifest = json.loads(DEFAULT_MANIFEST.read_text())
    source = args.source
    if source is None:
        if args.package != "gameshell" or not args.workflow_env:
            parser.error("--source is required")
        source = manifest["packages"]["gameshell"]["source_ref"]
    result = verify(manifest, args.package, source,
                    tag_object=args.tag_object, source_commit=args.source_commit)
    if not args.workflow_env:
        print(json.dumps(result, sort_keys=True))
        return
    config = manifest["packages"][args.package]
    if args.package == GREETER:
        print(f"SOURCE_TAG={source}\nTAG_SHA={args.tag_object}\nSOURCE_SHA={args.source_commit}")
        print(f"PKGVER={source.removeprefix('v')}")
    else:
        print(f'SOURCE_SHA={source}\nBASE_SHA={config["version_base_commit"]}')
        print(f'BASE_VERSION={config["version_base"]}')
        if args.package == "noctalia-custom":
            print(f"PKGVER={noctalia_version(config)}")

if __name__ == "__main__":
    main()
