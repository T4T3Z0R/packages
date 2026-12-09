"""Independently validate generated Pacman repository databases."""

import base64
import hashlib
import json
import os
import re
import resource
import subprocess
import sys
import tarfile
import tempfile

from pathlib import Path


MAX_METADATA = 1024 * 1024
MAX_INVENTORY = 32 * 1024 * 1024
MAX_DATABASE = 512 * 1024 * 1024
MAX_EXPANDED = 1024 * 1024 * 1024
MAX_PACKAGES = 4096

FIELD_MAP = {
    "pkgname": "NAME",
    "pkgbase": "BASE",
    "pkgver": "VERSION",
    "pkgdesc": "DESC",
    "size": "ISIZE",
    "url": "URL",
    "license": "LICENSE",
    "arch": "ARCH",
    "builddate": "BUILDDATE",
    "packager": "PACKAGER",
    "group": "GROUPS",
    "replaces": "REPLACES",
    "conflict": "CONFLICTS",
    "provides": "PROVIDES",
    "depend": "DEPENDS",
    "optdepend": "OPTDEPENDS",
    "makedepend": "MAKEDEPENDS",
    "checkdepend": "CHECKDEPENDS",
    "xdata": "XDATA",
}

MULTIPLE = {
    "license", "group", "replaces", "conflict",
    "provides", "depend", "optdepend",
    "makedepend", "checkdepend", "xdata",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def require_restricted_identity():
    uids = os.getresuid()
    gids = os.getresgid()

    require(
        len(set(uids)) == 1 and uids[0] > 0,
        "Validator must be unprivileged",
    )

    require(
        len(set(gids)) == 1 and gids[0] > 0,
        "Invalid validator group",
    )

    require(not os.getgroups(), "Unexpected supplementary groups")

    status = {}

    for line in Path("/proc/self/status").read_text().splitlines():
        key, separator, value = line.partition(":")

        if separator:
            status[key] = value.strip()

    for key in (
        "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb",
    ):
        require(
            int(status[key], 16) == 0,
            f"Unexpected validator capability: {key}",
        )

    require(
        status["NoNewPrivs"] == "1",
        "NoNewPrivs must be enabled",
    )


def bounded_command(arguments, maximum):
    """Capture command output with a hard file-size limit."""

    def limits():
        resource.setrlimit(
            resource.RLIMIT_FSIZE,
            (maximum + 1, maximum + 1),
        )

    with tempfile.TemporaryFile() as output:
        subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.DEVNULL,
            timeout=300,
            check=True,
            preexec_fn=limits,
        )

        output.seek(0)
        data = output.read(maximum + 1)

    require(len(data) <= maximum, "Command output exceeds limit")

    return data


def decode(data):
    require(b"\x00" not in data, "Unexpected NUL byte")
    require(b"\r" not in data, "Unexpected carriage return")

    return data.decode("utf-8", errors="strict")


def read_pkginfo(data):
    fields = {}

    for line in decode(data).split("\n"):
        if not line or line.startswith("#"):
            continue

        name, separator, value = line.partition(" = ")

        require(
            separator and name and value,
            "Malformed package metadata",
        )

        if name not in FIELD_MAP:
            continue

        if name not in MULTIPLE:
            require(
                name not in fields,
                "Duplicate scalar package metadata",
            )

        fields.setdefault(name, []).append(value)

    for name in ("pkgname", "pkgver", "arch", "size"):
        require(name in fields, f"Missing package field: {name}")

    return fields


def read_record(data):
    """Parse Pacman percent-delimited description records."""

    result = {}

    for section in decode(data).strip("\n").split("\n\n"):
        lines = section.split("\n")
        header = lines[0]

        require(
            re.fullmatch(r"%[A-Z0-9]+%", header) is not None,
            "Invalid database field header",
        )

        key = header[1:-1]
        values = lines[1:]

        require(key not in result, "Duplicate database field")
        require(values and all(values), "Empty database field")

        result[key] = values

    return result


def hash_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def regular_input(path):
    require(
        path.is_file() and not path.is_symlink(),
        "Invalid validator input",
    )

    require(
        not os.access(path, os.W_OK),
        "Validator input is writable",
    )


def package_expectations(package):
    regular_input(package)

    signature = Path(str(package) + ".sig")
    regular_input(signature)

    fields = read_pkginfo(
        bounded_command(
            ["/usr/bin/bsdtar", "-xOf", str(package), ".PKGINFO"],
            MAX_METADATA,
        )
    )

    name = fields["pkgname"][0]
    version = fields["pkgver"][0]
    architecture = fields["arch"][0]

    require(
        re.fullmatch(r"[a-z][a-z0-9-]*", name) is not None,
        "Invalid package name",
    )

    require(
        re.fullmatch(r"[A-Za-z0-9._+:-]+", version) is not None,
        "Invalid package version",
    )

    require(
        architecture in {"any", "x86_64"},
        "Unexpected package architecture",
    )

    # Epoch is part of package metadata, but not the
    # physical Pacman package filename.
    filename_version = version.split(":", 1)[-1]

    require(
        package.name
        == f"{name}-{filename_version}-{architecture}.pkg.tar.zst",
        "Package filename does not match metadata",
    )

    expected = {
        FIELD_MAP[key]: value
        for key, value in fields.items()
    }

    with signature.open("rb") as source:
        signature_bytes = source.read(MAX_METADATA + 1)

    require(
        0 < len(signature_bytes) <= MAX_METADATA,
        "Invalid package signature size",
    )

    expected.update({
        "FILENAME": [package.name],
        "CSIZE": [str(package.stat().st_size)],
        "SHA256SUM": [hash_file(package)],
        "PGPSIG": [
            base64.b64encode(signature_bytes).decode("ascii")
        ],
    })

    inventory = bounded_command(
        [
            "/usr/bin/bsdtar",
            "--exclude=^.*",
            "-tf",
            str(package),
        ],
        MAX_INVENTORY,
    )

    paths = decode(inventory).splitlines()

    for member in paths:
        require(
            member
            and not member.startswith("/")
            and ".." not in member.split("/")
            and not any(ord(c) < 32 for c in member),
            "Unsafe package inventory path",
        )

    ordered = sorted(
        set(paths),
        key=lambda value: value.encode("utf-8"),
    )

    return (
        f"{name}-{version}",
        expected,
        ordered,
    )


def read_database(path, directories, include_files):
    """Read database members without extracting filesystem objects."""

    regular_input(path)

    require(
        0 < path.stat().st_size <= MAX_DATABASE,
        "Invalid compressed database size",
    )

    expected_members = {
        f"{name}/desc"
        for name in directories
    }

    if include_files:
        expected_members.update(
            f"{name}/files"
            for name in directories
        )

    records = {}
    seen_directories = set()

    # Bound decompression before handing the result
    # to the archive parser.
    def limits():
        resource.setrlimit(
            resource.RLIMIT_FSIZE,
            (MAX_EXPANDED + 1, MAX_EXPANDED + 1),
        )

    with tempfile.TemporaryFile() as expanded:
        subprocess.run(
            ["/usr/bin/zstd", "-q", "-d", "-c", "--", str(path)],
            stdin=subprocess.DEVNULL,
            stdout=expanded,
            stderr=subprocess.DEVNULL,
            timeout=300,
            check=True,
            preexec_fn=limits,
        )

        require(
            0 < expanded.tell() <= MAX_EXPANDED,
            "Invalid expanded database size",
        )

        expanded.seek(0)

        with tarfile.open(fileobj=expanded, mode="r:") as archive:
            for member in archive:
                name = member.name.rstrip("/")

                if member.isdir():
                    require(
                        name in directories
                        and name not in seen_directories,
                        "Unexpected or duplicate database directory",
                    )

                    seen_directories.add(name)
                    continue

                require(
                    member.isfile()
                    and not member.issparse(),
                    "Non-regular database member",
                )

                require(
                    name in expected_members
                    and name not in records,
                    "Unexpected or duplicate database member",
                )

                maximum = (
                    MAX_METADATA
                    if name.endswith("/desc")
                    else MAX_INVENTORY
                )

                require(
                    0 < member.size <= maximum,
                    "Database member exceeds size limit",
                )

                with archive.extractfile(member) as source:
                    data = source.read(maximum + 1)

                require(
                    len(data) == member.size,
                    "Database member size mismatch",
                )

                records[name] = data

    require(
        set(records) == expected_members,
        "Incomplete database member inventory",
    )

    require(
        seen_directories == set(directories),
        "Incomplete database directory inventory",
    )

    return records


def metadata_diagnostic(name, expected, observed):
    """Report bounded differences without authorizing mismatched records."""

    def describe(values, field):
        if values is None:
            return None

        encoded = json.dumps(
            values, ensure_ascii=True, separators=(",", ":")
        ).encode("ascii")

        result = {
            "count": len(values),
            "sha256": hashlib.sha256(encoded).hexdigest(),
        }

        # Never dump embedded signature material.
        if field != "PGPSIG":
            result["sample"] = [
                value[:160] for value in values[:3]
            ]
            result["sample_truncated"] = (
                len(values) > 3
                or any(len(value) > 160 for value in values[:3])
            )

        return result

    missing = sorted(set(expected) - set(observed))
    additional = sorted(set(observed) - set(expected))
    different = sorted(
        key for key in expected.keys() & observed.keys()
        if expected[key] != observed[key]
    )

    result = {
        "package": name,
        "missing": missing[:64],
        "additional": additional[:64],
        "different": different[:64],
        "missing_count": len(missing),
        "additional_count": len(additional),
        "different_count": len(different),
        "fields": [],
    }

    for key in (missing + additional + different)[:32]:
        wanted = expected.get(key)
        actual = observed.get(key)

        result["fields"].append({
            "field": key,
            "expected": describe(wanted, key),
            "observed": describe(actual, key),
            "order_only": (
                wanted is not None
                and actual is not None
                and wanted != actual
                and sorted(wanted) == sorted(actual)
            ),
        })

    print(
        "W02-C-METADATA-DIAGNOSTIC "
        + json.dumps(result, ensure_ascii=True, sort_keys=True),
        file=sys.stderr,
        flush=True,
    )


def verify(directory, repository, *, allow_empty=False):
    require(
        re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]*", repository
        ) is not None,
        "Invalid repository identity",
    )

    require(
        not os.access(directory, os.W_OK),
        "Validator input directory is writable",
    )

    packages = sorted(directory.glob("*.pkg.tar.zst"))

    require(
        (allow_empty or bool(packages)) and len(packages) <= MAX_PACKAGES,
        "Invalid repository package count",
    )

    expected = {}

    for package in packages:
        name, record, inventory = package_expectations(package)

        require(
            name not in expected,
            "Duplicate package database identity",
        )

        expected[name] = (record, inventory)

    database = read_database(
        directory / f"{repository}.db",
        expected,
        False,
    )

    files = read_database(
        directory / f"{repository}.files",
        expected,
        True,
    )

    mismatched = []

    # Diagnostic aggregation is bounded. Exceeding the limit
    # remains a rejection, never successful qualification.
    diagnostic_limit = 64

    for name, (record, inventory) in expected.items():
        key = f"{name}/desc"

        require(
            database[key] == files[key],
            "Database description records disagree",
        )

        observed = read_record(database[key])

        if observed != record:
            mismatched.append(("metadata", name))

            require(
                len(mismatched) <= diagnostic_limit,
                "Repository diagnostic limit exceeded",
            )

            metadata_diagnostic(name, record, observed)

        raw_inventory = decode(files[f"{name}/files"])
        lines = raw_inventory.splitlines()

        require(
            lines and lines[0] == "%FILES%",
            "Invalid database file inventory header",
        )

        while lines and lines[-1] == "":
            lines.pop()

        if lines[1:] != inventory:
            mismatched.append(("files", name))

            require(
                len(mismatched) <= diagnostic_limit,
                "Repository diagnostic limit exceeded",
            )

            actual = lines[1:]

            print(
                "W02-C-FILES-DIAGNOSTIC "
                + json.dumps({
                    "package": name,
                    "expected_count": len(inventory),
                    "observed_count": len(actual),
                    "order_only": sorted(actual) == sorted(inventory),
                    "missing_count": len(set(inventory) - set(actual)),
                    "additional_count": len(set(actual) - set(inventory)),
                }, ensure_ascii=True, sort_keys=True),
                file=sys.stderr,
                flush=True,
            )

    # Preserve rejection of every metadata and inventory mismatch.
    # No verified inventory is returned after a discrepancy.
    if mismatched:
        kind, name = mismatched[0]
        label = "metadata" if kind == "metadata" else "file inventory"

        raise ValueError(
            f"Package database {label} mismatch: {name}; "
            f"{len(mismatched)} discrepancy records"
        )

    return [
        {
            "name": record["NAME"][0], "version": record["VERSION"][0],
            "architecture": record["ARCH"][0], "filename": record["FILENAME"][0],
        }
        for record, _ in expected.values()
    ]


def main():
    inventory = sys.argv[3:] == ["--inventory"]
    require(len(sys.argv) == 3 or inventory, "Invalid validator arguments")

    require_restricted_identity()

    # Limit address space independently of output limits.
    resource.setrlimit(
        resource.RLIMIT_AS,
        (2 * 1024**3, 2 * 1024**3),
    )

    packages = verify(Path(sys.argv[1]), sys.argv[2], allow_empty=inventory)
    if inventory:
        print(json.dumps(packages))
    else:
        print(f"PASS: Independently verified {len(packages)} packages")


if __name__ == "__main__":
    try:
        main()
    except (
        OSError, ValueError, UnicodeError,
        tarfile.TarError, subprocess.SubprocessError,
    ) as error:
        raise SystemExit(f"Repository validation failed: {error}")
