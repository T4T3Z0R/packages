"""Restricted stable MATE Git source policy."""

import re

POLICY = "stable-mate-git-tag"
PACKAGE = "engrampa"
UPSTREAM = "mate-desktop/engrampa"

TAG = re.compile(
    r"v([0-9]+)[.]([0-9]+)[.]([0-9]+)",
    re.ASCII,
)


def stable_version(tag):
    """Return a canonical stable MATE version."""
    if not isinstance(tag, str):
        raise ValueError("Invalid MATE source tag")

    match = TAG.fullmatch(tag)

    if match is None:
        raise ValueError("Invalid MATE source tag")

    parts = match.groups()

    if any(str(int(part)) != part for part in parts):
        raise ValueError("Noncanonical MATE source version")

    if int(parts[1]) % 2:
        raise ValueError("MATE development series is not stable")

    return ".".join(parts)


def validate_source(name, upstream, selected):
    if name != PACKAGE or upstream != UPSTREAM:
        raise ValueError("Unsupported MATE upstream repository")

    return stable_version(selected)


def is_stable_tag(tag):
    try:
        stable_version(tag)
    except ValueError:
        return False

    return True


SOURCE_BLOCK = """source=(
  "git+https://github.com/mate-desktop/engrampa.git#tag=v$pkgver"
  git+https://github.com/mate-desktop/mate-submodules.git
  engrampa-fix-window-size.patch
)"""

PATCH_NAME = "engrampa-fix-window-size.patch"

# First independently qualified release containing upstream PR #559.
PATCH_RETIREMENT_VERSION = (1, 28, 7)

PATCHLESS_SOURCE_BLOCK = SOURCE_BLOCK.replace(
    "  engrampa-fix-window-size.patch\n", ""
)

PATCH_PREPARE_BLOCK = (
    "  # Fix window size growing with client-side decorations\n"
    "  # https://github.com/mate-desktop/engrampa/pull/559\n"
    "  git apply -3 ../engrampa-fix-window-size.patch\n\n"
)


def patch_required(version):
    canonical = stable_version("v" + version)
    return tuple(map(int, canonical.split("."))) < PATCH_RETIREMENT_VERSION

B2 = re.compile(r"[0-9a-f]{128}", re.ASCII)

CHECKSUM_BLOCK = re.compile(
    r"^b2sums=\(\n"
    r"  ([0-9a-f]{128})\n"
    r"  SKIP\n"
    r"(?:  ([0-9a-f]{128})\n)?"
    r"\)$",
    re.MULTILINE | re.ASCII,
)


def verify_recipe_layout(source):
    """Validate the exact approved source/checksum arrangement."""
    declarations = re.findall(
        r"^[ \t]*source(?:_[A-Za-z0-9_]+)?[ \t]*\+?=",
        source,
        re.MULTILINE,
    )

    if len(declarations) != 1:
        raise ValueError("Engrampa: unexpected source declarations")

    versions = re.findall(
        r"^pkgver=([0-9]+\.[0-9]+\.[0-9]+)$",
        source,
        re.MULTILINE,
    )

    if len(versions) != 1:
        raise ValueError("Engrampa: invalid recipe version")

    patched = patch_required(versions[0])
    expected_source = (
        SOURCE_BLOCK if patched else PATCHLESS_SOURCE_BLOCK
    )

    if patched:
        if (
            source.count(PATCH_PREPARE_BLOCK) != 1
            or source.count(PATCH_NAME) != 2
        ):
            raise ValueError("Engrampa: invalid patch preparation")
    elif PATCH_NAME in source:
        raise ValueError("Engrampa: retired patch still referenced")

    if source.count(expected_source + "\n") != 1:
        raise ValueError("Engrampa: unexpected source layout")

    checksum_declarations = re.findall(
        r"^[ \t]*(?:md5|sha1|sha224|sha256|sha384|sha512|b2)"
        r"sums(?:_[A-Za-z0-9_]+)?[ \t]*\+?=",
        source,
        re.MULTILINE,
    )

    if len(checksum_declarations) != 1:
        raise ValueError("Engrampa: unexpected checksum declarations")

    matches = list(CHECKSUM_BLOCK.finditer(source))

    if len(matches) != 1:
        raise ValueError("Engrampa: invalid BLAKE2b checksum layout")

    match = matches[0]

    if (match.group(2) is not None) != patched:
        raise ValueError("Engrampa: checksum layout/version mismatch")

    return match


def replace_primary_checksum(source, checksum):
    """Replace only the primary Git source checksum."""
    if not isinstance(checksum, str) or not B2.fullmatch(checksum):
        raise ValueError("Engrampa: invalid primary BLAKE2b checksum")

    match = verify_recipe_layout(source)
    start, end = match.span(1)

    return source[:start] + checksum + source[end:]


def transition_recipe(source, candidate_version):
    """Retire only the known upstreamed window-size patch."""
    match = verify_recipe_layout(source)

    if match.group(2) is None or patch_required(candidate_version):
        return source

    source = source[:match.start(2) - 2] + source[match.end(2) + 1:]
    source = source.replace(SOURCE_BLOCK, PATCHLESS_SOURCE_BLOCK, 1)
    source = source.replace(PATCH_PREPARE_BLOCK, "", 1)

    return source


def verify_patch(source, directory):
    """Verify the local patch against its declared BLAKE2b checksum."""
    import hashlib

    match = verify_recipe_layout(source)

    if match.group(2) is None:
        # Draft selection may retain the historical file temporarily.
        # The publisher independently requires its removal.
        return None

    patch = directory / PATCH_NAME

    if not patch.is_file() or patch.is_symlink():
        raise ValueError("Engrampa: missing or invalid local patch")

    actual = hashlib.blake2b(patch.read_bytes()).hexdigest()

    if actual != match.group(2):
        raise ValueError("Engrampa: local patch checksum mismatch")

    return actual
