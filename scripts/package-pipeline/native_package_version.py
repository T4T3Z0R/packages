"""Full Pacman package identities and the native ALPM comparator."""

import re
import subprocess


FULL_VERSION = re.compile(r"(?:[0-9]+:)?[A-Za-z0-9][A-Za-z0-9._+]*-[0-9]+(?:\.[0-9]+)?")
# Existing historical metadata and schema-1 pruning journals used this
# grammar. Keep it confined to the historical authority path.
HISTORICAL_VERSION = re.compile(r"(?:[0-9]+:)?[A-Za-z0-9._+]+-[0-9.]+")


def filename_version(version):
    if not isinstance(version, str) or not FULL_VERSION.fullmatch(version):
        raise ValueError("Invalid full package version (epoch, pkgver, pkgrel)")
    return version.rsplit(":", 1)[-1]


def compare_versions(left, right):
    filename_version(left)
    filename_version(right)
    return _vercmp(left, right)


def historical_filename_version(version):
    if not isinstance(version, str) or not HISTORICAL_VERSION.fullmatch(version):
        raise ValueError("Invalid full historical package version")
    return version.rsplit(":", 1)[-1]


def compare_historical_versions(left, right):
    historical_filename_version(left)
    historical_filename_version(right)
    return _vercmp(left, right)


def _vercmp(left, right):
    result = subprocess.run(
        ["vercmp", left, right], check=True, capture_output=True,
        text=True, timeout=10,
    ).stdout
    if not re.fullmatch(r"(?:-1|0|1)\n?", result):
        raise ValueError("Invalid vercmp result")
    return int(result)
