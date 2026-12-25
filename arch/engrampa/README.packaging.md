# Engrampa packaging provenance

This package is derived from the official Arch Linux Engrampa
packaging recipe originally imported at version 1.28.5-3.

- Original packaging repository:
  https://gitlab.archlinux.org/archlinux/packaging/packages/engrampa
- Original packaging revision:
  e442041cc10c4080d78473a9fcdec75872b34688
- Original packaging tag: 1.28.5-3
- Packaging licensing: see LICENSE.packaging, LICENSES and REUSE.toml
- Upstream: https://github.com/mate-desktop/engrampa
- Selected upstream source tag: v1.28.7
- Upstream license: GPL-2.0-or-later
- Auxiliary source: https://github.com/mate-desktop/mate-submodules

The original PKGBUILD attribution, build configuration and
submodule checkout procedure are preserved. The package version
and primary source checksum have been updated for v1.28.7.

The original Arch packaging included a window-sizing patch
addressing growth when using client-side decorations:

https://github.com/mate-desktop/engrampa/pull/559

This fix is incorporated upstream in v1.28.7. The redundant
local patch and its active packaging annotation are retired.

The original recipe and patch are preserved byte-for-byte in
tests/package-pipeline/fixtures/engrampa-1.28.5/ for regression
testing. The historical recipe is attributed to Arch Linux
contributors under 0BSD; the historical patch is attributed to
Engrampa contributors under GPL-2.0-or-later.

Repository build, validation, signing and publication are
managed by the T4T3Z0R shared package pipeline.
