# GameShell Arch package

This package follows GameShell's upstream `latest` prerelease tag and freezes
each published package to the exact commit to which that tag points.

The upstream standalone archive expects to create its temporary game tree and
save archive beside itself. Because `/usr/bin` and `/usr/share` are not
user-writable, the packaged launcher keeps a per-user copy under:

`${XDG_DATA_HOME:-$HOME/.local/share}/gameshell/`

Set `GAMESHELL_HOME` to use a different directory.

GameShell saves are self-extracting archives that contain both player progress
and the GameShell code that created the save. The launcher therefore prefers
the newest `gameshell-save*.sh` file when one exists. Package upgrades refresh
the starter archive for new games but deliberately do not rewrite an existing
saved game.

The package also installs the complete corresponding upstream source archive
for its exact source commit under `/usr/share/gameshell/source/`.

## Updates

The scheduled package upstream check discovers changes to GameShell's official
mutable `latest` tag. Discovery and candidate review do not select or publish a
source. The selected source is the exact approved commit recorded in
`arch/packages/manifest.json`; owner approval and a reviewed source-selection
change are required to advance it. The publishing workflow validates the
approved commit, not the current moving tag. It accepts a recipe-validation pull
request or an explicit dispatch with the approved `source_ref`. Signing and
publication require a separate explicit publication request on `main` and
approval through the `arch-repo-publish` environment. See the
[operator guide](../../docs/package-operations-r04-c.md).
