"""Apply and verify one exact GitHub release asset transition at a time."""

import hashlib
import http.client
import json
import os
import tempfile
from pathlib import Path
from urllib.parse import urlencode

from candidate_archive import MAX_COMPRESSED_BYTES
from live_publication import check_snapshot, download_asset, require, verify_file
from package_transport import CHUNK_BYTES, identity, open_regular, unique_object
from release_asset_snapshot import asset_identity

RESPONSE_LIMIT = 64 * 1024


def stream_content(stream, before, *, copy_to=None):
    digest = hashlib.sha256()
    size = 0
    while block := stream.read(CHUNK_BYTES):
        size += len(block)
        require(size <= before.st_size, "Authorized file grew")
        digest.update(block)
        if copy_to is not None:
            copy_to.write(block)
    require(size == before.st_size and identity(before) == identity(os.fstat(stream.fileno())),
            "Authorized file changed while reading")
    return {"size": size, "sha256": digest.hexdigest()}


def file_content(path, maximum=MAX_COMPRESSED_BYTES):
    fd, before = open_regular(path, maximum)
    with os.fdopen(fd, "rb") as stream:
        return stream_content(stream, before), identity(before)


def mutate(method, host, endpoint, expected_status, *, body=None, size=0):
    # Fixed hosts, one request, no redirects or retries. A transport failure
    # or an unexpected response leaves the outcome unknown to this execution.
    connection = http.client.HTTPSConnection(host, timeout=120)
    try:
        connection.request(method, endpoint, body=body, headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "packages-protected-publication",
            "Content-Type": "application/octet-stream",
            "Content-Length": str(size),
        })
        with connection.getresponse() as response:
            require(response.status == expected_status,
                    f"GitHub returned HTTP {response.status} for {method} {endpoint}")
            payload = response.read(RESPONSE_LIMIT + 1)
            require(len(payload) <= RESPONSE_LIMIT, "Oversized mutation response")
            return payload
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise ValueError(f"Unconfirmed release mutation; execution stopped: {error}") from None
    finally:
        connection.close()


def upload(repository, release_id, path, content, *, before_mutation):
    # Upload a private copy of the bytes hashed at this boundary. The source
    # path and its inode are no longer consulted once the request starts.
    with tempfile.TemporaryFile() as payload:
        fd, before = open_regular(path, content["size"])
        with os.fdopen(fd, "rb") as stream:
            observed = stream_content(stream, before, copy_to=payload)
        size = observed["size"]
        require(all(observed[key] == content[key] for key in observed),
                f"Authorized upload bytes changed: {path.name}")
        payload.seek(0)
        before_mutation()
        response = mutate(
            "POST", "uploads.github.com", f"/repos/{repository}/releases/{release_id}/assets?"
            + urlencode({"name": path.name}), 201, body=payload, size=size,
        )
    return asset_identity(json.loads(response, object_pairs_hook=unique_object))


def delete(repository, asset_id):
    mutate("DELETE", "api.github.com", f"/repos/{repository}/releases/assets/{asset_id}", 204)


class ReleaseAssets:
    """In-memory expected inventory. A failed operation is terminal for the caller."""

    def __init__(self, read, initial, *, deletions=None):
        self.read = read
        self.expected = {**initial, "assets": dict(initial["assets"])}
        self.seen = {record["id"] for record in initial["assets"].values()}
        self.deletions = dict(deletions or {})

    def check(self):
        check_snapshot(self.expected, self.read)

    def confirm(self, assets):
        successor = {**self.expected, "assets": assets}
        check_snapshot(successor, self.read)
        self.expected = successor

    def add(self, path, content, *, before_mutation):
        assets = self.expected["assets"]
        require(path.name not in assets, f"Asset already exists: {path.name}")

        def check_boundary():
            before_mutation()
            self.check()

        name, record = upload(self.expected["repository"], self.expected["release_id"],
                              path, content, before_mutation=check_boundary)
        require(name == path.name and record["id"] not in self.seen
                and all(record[key] == content[key] for key in ("size", "sha256")),
                f"Unexpected upload response identity: {path.name}")
        successor = {**assets, name: record}
        check_snapshot({**self.expected, "assets": successor}, self.read)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            download_asset(name, record, target, repository=self.expected["repository"])
            verify_file(target / name, record)
        self.confirm(successor)
        self.seen.add(record["id"])

    def remove(self, name, original, *, before_mutation):
        assets = self.expected["assets"]
        require(original is not None and self.deletions.get(name) == assets.get(name) == original,
                f"Asset is outside the authorized deletion state: {name}")
        before_mutation()
        self.check()
        delete(self.expected["repository"], original["id"])
        self.confirm({key: value for key, value in assets.items() if key != name})
