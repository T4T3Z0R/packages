"""Read exact release and asset identities from GitHub."""

import json
import re


def read_snapshot(run, repo, tag, *, rolling=False):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid repository identity")
    document = json.loads(run("gh", "api", f"repos/{repo}/releases/tags/{tag}"))
    if not isinstance(document, dict):
        raise ValueError("Invalid release response")
    release_id = document.get("id")
    if (type(release_id) is not int or release_id <= 0
            or document.get("tag_name") != tag or document.get("draft") is not False
            or (rolling and document.get("prerelease") is not False)):
        raise ValueError("Invalid release identity")

    pages = json.loads(run(
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/releases/{release_id}/assets?per_page=100",
    ))
    if not isinstance(pages, list) or not pages:
        raise ValueError("Invalid release asset inventory")
    assets, ids = {}, set()
    for page in pages:
        if not isinstance(page, list):
            raise ValueError("Invalid release asset page")
        for asset in page:
            if not isinstance(asset, dict):
                raise ValueError("Invalid release asset response")
            name, asset_id, size, checksum, updated = (
                asset.get(key) for key in ("name", "id", "size", "digest", "updated_at")
            )
            if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._+-]+", name)
                    or name in (".", "..") or type(asset_id) is not int or asset_id <= 0
                    or type(size) is not int or size <= 0 or not isinstance(checksum, str)
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", checksum)
                    or asset.get("state") != "uploaded" or not isinstance(updated, str)
                    or not updated):
                raise ValueError("Invalid release asset metadata")
            if name in assets or asset_id in ids:
                raise ValueError("Duplicate release asset identity")
            ids.add(asset_id)
            assets[name] = {
                "id": asset_id, "size": size, "sha256": checksum.removeprefix("sha256:"),
                "state": asset["state"], "updated_at": updated,
            }
    return {"repository": repo, "release": tag, "release_id": release_id, "assets": assets}
