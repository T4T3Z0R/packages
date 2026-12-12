"""Read exact release and asset identities from GitHub."""

import json
import re

from package_transport import unique_object


def asset_identity(asset):
    if not isinstance(asset, dict):
        raise ValueError("Invalid release asset response")
    name, asset_id, size, checksum, updated = (
        asset.get(key) for key in ("name", "id", "size", "digest", "updated_at")
    )
    if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._+-]{1,255}", name)
            or name in (".", "..") or type(asset_id) is not int or asset_id <= 0
            or type(size) is not int or size <= 0 or not isinstance(checksum, str)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", checksum)
            or asset.get("state") != "uploaded" or not isinstance(updated, str)
            or not updated or len(updated) > 64):
        raise ValueError("Invalid release asset metadata")
    return name, {
        "id": asset_id, "size": size, "sha256": checksum.removeprefix("sha256:"),
        "state": asset["state"], "updated_at": updated,
    }


def read_snapshot(run, repo, tag, *, rolling=False, require_release_url=False,
                  expected_id=None, max_assets=None):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid repository identity")
    selector = f"tags/{tag}" if expected_id is None else str(expected_id)
    document = json.loads(run("gh", "api", f"repos/{repo}/releases/{selector}"),
                          object_pairs_hook=unique_object)
    if not isinstance(document, dict):
        raise ValueError("Invalid release response")
    release_id = document.get("id")
    if (type(release_id) is not int or release_id <= 0
            or (expected_id is not None and release_id != expected_id)
            or document.get("tag_name") != tag or document.get("draft") is not False
            or (rolling and document.get("prerelease") is not False)):
        raise ValueError("Invalid release identity")
    if require_release_url:
        url = document.get("url")
        expected_url = f"https://api.github.com/repos/{repo}/releases/{release_id}"
        if not isinstance(url, str) or url.lower() != expected_url.lower():
            raise ValueError("Historical destination URL does not match repository and release ID")

    pages = json.loads(run(
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/releases/{release_id}/assets?per_page=100",
    ), object_pairs_hook=unique_object)
    if not isinstance(pages, list) or not pages:
        raise ValueError("Invalid release asset inventory")
    assets, ids = {}, set()
    for index, page in enumerate(pages):
        if not isinstance(page, list):
            raise ValueError("Invalid release asset page")
        if max_assets is not None:
            if len(page) > 100 or (index < len(pages) - 1 and len(page) != 100):
                raise ValueError("Invalid recovery inventory pagination")
            if len(assets) + len(page) > max_assets:
                raise ValueError("Release inventory exceeds asset limit")
        for asset in page:
            name, record = asset_identity(asset)
            if name in assets or record["id"] in ids:
                raise ValueError("Duplicate release asset identity")
            ids.add(record["id"])
            assets[name] = record
    return {"repository": repo, "release": tag, "release_id": release_id, "assets": assets}
