"""Controlled API and subprocess driver for the shared publisher."""

import base64
import copy
import hashlib
import io
import json
import os
import re
import runpy
import shlex
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

PIPELINE = Path(__file__).resolve().parents[2] / "scripts/package-pipeline"
sys.path.insert(0, str(PIPELINE))

import live_publication as live
from package_release_contract import workflow_file
from package_transport import encode_manifest, transport_prefix

CONFIG = "fixture-publication.json"
RESULTS = "fixture-operations.json"
RECOVERY_TAG = "arch-publication-recovery"
RECOVERY_ID = 90
REPOSITORY_ID = 12345


def asset(data, identity):
    return {
        "id": identity, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "state": "uploaded", "updated_at": "2026-11-25T07:17:31Z",
    }


def remote_asset(data, identity):
    return [asset(data, identity), base64.b64encode(data).decode()]


def document_api(record, name):
    return {**record, "name": name, "digest": "sha256:" + record["sha256"]}


def authorization_evidence(auth, version):
    """Supply the same bounded evidence shape as the W02 authorizer."""
    family, run, attempt = auth["package"], str(auth["run"]), str(auth["execution_attempt"])
    prefix = transport_prefix(family, run, attempt)
    files = [{**record, "transport": f"{prefix}-{slot}.pkg.tar.zst"}
             for slot, record in enumerate(auth["files"], 1)]
    manifest = {"schema": 1, "family": family, "version": version, "run": run,
                "attempt": attempt, "files": files}
    return {**auth, "workflow": workflow_file(family), "workflow_id": 601, "job_id": 602,
            "source": "a" * 40, "revision": "b" * 40, "fingerprint": "c" * 64,
            "policy_fingerprint": "d" * 64, "environment_id": 603, "version": version,
            "producer_attempt": int(attempt), "artifacts": [str(i + 100) for i in range(len(files) + 1)],
            "files": files, "manifest_sha256": hashlib.sha256(encode_manifest(manifest)).hexdigest(),
            "acceptance": {**auth["acceptance"], "issue": None, "approval_event": None,
                           "merge": "e" * 40}}


def setup_api(root, env, snapshot, original_bytes, candidates, *, history=(), native=False,
              auth_driver=None):
    config = {
        "snapshot": snapshot, "packages": list(candidates.values()), "read": {},
        "native": native, "auth_driver": auth_driver, "release": {
            RECOVERY_TAG: {"id": RECOVERY_ID, "assets": {}},
            live.TAG: {"id": snapshot["release_id"], "assets": {
                name: [record, base64.b64encode(original_bytes[name]).decode()]
                for name, record in snapshot["assets"].items()
            }},
            **{f"arch-history-{name}": {"id": 200 + i, "assets": {}}
               for i, name in enumerate(history)},
        },
        "retention": {},
    }
    (root / CONFIG).write_text(json.dumps(config))
    env.update({
        "GH_TOKEN": "offline-fixture", "GH_REPO": live.REPOSITORY, "RELEASE_TAG": live.TAG,
        "REPO_NAME": "t4t3z0r", "GITHUB_WORKSPACE": str(root),
        live.AUTHORITY_ENV: hashlib.sha256(live.prepared_bytes(root)).hexdigest(),
    })
    install_driver(root / "bin")
    return config


def install_driver(bindir):
    bindir.mkdir(exist_ok=True)
    driver = bindir / "python3"
    quoted = shlex.quote(sys.executable)
    driver.write_text(
        "#!/bin/bash\n"
        'if [[ $# == 3 && $1 == -I && $2 == -B && ${3##*/} == publish-repository.py ]]; then\n'
        f'  exec {quoted} -I -B {shlex.quote(str(Path(__file__).resolve()))} "$3"\n'
        "fi\n"
        f'exec {quoted} "$@"\n'
    )
    driver.chmod(0o755)


class Response(io.BytesIO):
    def __init__(self, status, payload=b""):
        super().__init__(payload)
        self.status = status


class API:
    """Emulate release endpoints and record the actual mutation requests."""

    def __init__(self, root, config):
        self.root = root
        self.config = config
        self.releases = config["release"]
        self.operations = []
        self.refreshes = []
        self.next_id = max([500, *(record["id"] for release in self.releases.values()
                                   for record, _ in release["assets"].values())])
        self.requests = 0
        self.prunes = []
        self.downloads = []
        self.got = {}

    def save(self):
        (self.root / RESULTS).write_text(json.dumps({
            "operations": self.operations, "release": self.releases,
            "prunes": self.prunes, "download_ids": self.downloads, "refreshes": self.refreshes,
        }))

    def find_release(self, identity):
        return next((tag, release) for tag, release in self.releases.items()
                    if release["id"] == identity)

    def find_asset(self, identity):
        return next((tag, name, pair) for tag, release in self.releases.items()
                    for name, pair in release["assets"].items() if pair[0]["id"] == identity)

    def change(self, spec):
        kind = spec[0]
        if kind == "revoke":
            self.config["revoked"] = True
            return
        _, tag, *args = spec
        if kind == "local":
            path = self.root / tag
            path.write_bytes(path.read_bytes() + b"modified")
            return
        if kind == "revocation-file":
            # Let the real W02-B fixture authorizer see the closed issue.
            Path(tag).write_text(json.dumps(args[0]))
            return
        release = self.releases[tag]
        if kind == "replace-release":
            release["id"] += 100
        elif kind == "replace":
            name, = args
            record, _ = release["assets"][name]
            record["id"] += 10000
        elif kind == "drop":
            del release["assets"][args[0]]
        elif kind == "corrupt":
            release["assets"][args[0]][1] = base64.b64encode(b"wrong bytes").decode()
        elif kind == "digest":
            release["assets"][args[0]][0]["sha256"] = "0" * 64
        elif kind == "insert":
            release["assets"][args[0]] = remote_asset(b"unexpected", 801)
        else:
            raise AssertionError(spec)

    def apply(self, when):
        for spec in self.config.get(when, []):
            self.change(spec)

    def get(self, args):
        assert tuple(args[0:2]) == ("gh", "api"), args
        endpoint = args[-1]
        if endpoint == f"repos/{live.REPOSITORY}":
            return json.dumps(self.config.get("repository", {
                "id": REPOSITORY_ID, "full_name": live.REPOSITORY,
            }))
        assert endpoint.startswith(f"repos/{live.REPOSITORY}/"), endpoint
        direct = re.fullmatch(r".+/releases/([0-9]+)", endpoint)
        if direct or "/releases/tags/" in endpoint:
            tag = endpoint.rsplit("/", 1)[1]
            if direct:
                tag = next((tag for tag, release in self.releases.items()
                            if release["id"] == int(direct[1])), None)
            if tag not in self.releases:
                raise OSError(f"Missing fixture release {tag}")
            observation = (tag, self.requests)
            count = self.got[observation] = self.got.get(observation, 0) + 1
            self.apply(f"snapshot:{tag}:{self.requests}:{count}")
            release = self.releases[tag]
            return json.dumps({
                "id": release["id"], "tag_name": release.get("tag_name", tag),
                "url": release.get("url", f"https://api.github.com/repos/{live.REPOSITORY}/releases/{release['id']}"),
                "prerelease": False, "draft": False,
            })
        if "/assets?" in endpoint:
            assert "--slurp" in args and "--paginate" in args
            tag, release = self.find_release(int(endpoint.split("/")[-2]))
            records = [document_api(record, name) for name, (record, _) in release["assets"].items()]
            if tag == self.config.get("inventory_tag") and self.requests >= self.config.get("at", 0):
                defect = self.config.get("inventory_defect")
                if defect == "error":
                    raise OSError("inventory unavailable")
                if defect == "invalid":
                    return "[]"
                if defect == "duplicate":
                    records.append(records[0])
                if defect == "duplicate-id":
                    records.append({**records[0], "name": "non-package.txt"})
                if defect == "duplicate-name":
                    records.append({**records[0], "id": 99999})
                if defect == "incomplete":
                    records.pop()
            return json.dumps([records[i:i + 100] for i in range(0, len(records), 100)] or [[]])
        raise AssertionError(args)

    def download(self, args, output):
        assert tuple(args[0:6]) == ("gh", "api", "--method", "GET", "-H", "Accept: application/octet-stream")
        assert args[-1].startswith(f"repos/{live.REPOSITORY}/releases/assets/")
        identity = int(args[-1].rsplit("/", 1)[1])
        tag, name, (_, data) = self.find_asset(identity)
        self.downloads.append([tag, name, identity])
        if name in self.config.get("inaccessible", ()):
            raise OSError("asset unavailable")
        output.write(base64.b64decode(data))

    def connection(self, host, *, timeout):
        api = self

        class Connection:
            def request(self, method, endpoint, *, body, headers):
                assert headers["Authorization"] == "Bearer offline-fixture"
                assert headers["X-GitHub-Api-Version"] == "2022-11-28"
                assert timeout > 0
                api.requests += 1
                request = api.requests
                api.apply(f"before-{request}")
                if method == "POST":
                    assert host == "uploads.github.com"
                    path = urlsplit(endpoint)
                    match = re.fullmatch(fr"/repos/{live.REPOSITORY}/releases/([0-9]+)/assets", path.path)
                    assert match
                    identity = int(match[1])
                    tag, release = api.find_release(identity)
                    name, = parse_qs(path.query)["name"]
                    api.operations.append([method, tag, name, identity])
                    if api.config.get("deny") == request or name in release["assets"]:
                        self.reply = Response(422)
                        return
                    data = body.read()
                    assert len(data) == int(headers["Content-Length"])
                    api.next_id += 1
                    release["assets"][name] = remote_asset(data, api.next_id)
                    response = document_api(release["assets"][name][0], name)
                    response.update(api.config.get(f"response-{request}", {}))
                    self.reply = Response(201, json.dumps(response).encode())
                else:
                    assert method == "DELETE" and host == "api.github.com" and body is None
                    match = re.fullmatch(fr"/repos/{live.REPOSITORY}/releases/assets/([0-9]+)", endpoint)
                    assert match
                    identity = int(match[1])
                    try:
                        tag, name, _ = api.find_asset(identity)
                    except StopIteration:
                        api.operations.append([method, None, None, identity])
                        self.reply = Response(404)
                        return
                    api.operations.append([method, tag, name, identity])
                    if api.config.get("deny") == request:
                        self.reply = Response(403)
                        return
                    del api.releases[tag]["assets"][name]
                    self.reply = Response(204)
                api.apply(f"after-{request}")

            def getresponse(self):
                if api.config.get("ambiguous") == api.requests:
                    raise ConnectionResetError("fixture lost the response after the mutation")
                return self.reply

            def close(self):
                pass

        return Connection()


def drive(script):
    from publication_recovery import RecoveryStore

    root = Path.cwd()
    config = json.loads((root / CONFIG).read_text())
    api = API(root, config)
    publisher = runpy.run_path(script)
    history = runpy.run_path(str(Path(script).with_name("publish-history.py")))
    recovery = RecoveryStore(live.REPOSITORY, REPOSITORY_ID, RECOVERY_ID,
                             run=lambda *args: api.get(args))
    checked_output, run = subprocess.check_output, subprocess.run

    def command(args, **kwargs):
        if args[0] == "gh":
            return api.get(args)
        return checked_output(args, **kwargs)

    def run_command(args, **kwargs):
        if args[0] == "vercmp" and not config["native"]:
            _, left, right = args
            assert all(re.fullmatch(r"[0-9]\.[0-9]-1", version) for version in (left, right))
            return subprocess.CompletedProcess(args, 0, stdout=str((left > right) - (left < right)))
        if args[0] != "gh":
            return run(args, **kwargs)
        if "-H" in args:
            api.download(args, kwargs["stdout"])
            return subprocess.CompletedProcess(args, 0)
        # The archival and rolling write paths must use exact HTTPS endpoints.
        if tuple(args[:4]) == ("gh", "api", "--method", "DELETE"):
            connection = api.connection("api.github.com", timeout=120)
            connection.request("DELETE", "/" + args[4], body=None, headers={
                "Authorization": "Bearer offline-fixture", "X-GitHub-Api-Version": "2022-11-28",
            })
            with connection.getresponse() as response:
                if response.status != 204:
                    raise subprocess.CalledProcessError(response.status, args)
            return subprocess.CompletedProcess(args, 0, stdout="")
        if args[1] == "api":
            return subprocess.CompletedProcess(args, 0, stdout=api.get(args))
        raise AssertionError(f"Unexpected fixture GitHub command: {args}")

    def refresh(boundary):
        api.refreshes.append(boundary)
        api.apply(f"refresh-{len(api.refreshes)}")
        if config.get("revoked"):
            raise ValueError("Publication authority was revoked")
        if config["auth_driver"]:
            return json.loads(checked_output(
                [sys.executable, "-I", "-B", *config["auth_driver"], boundary], text=True,
            ))
        auth = copy.deepcopy(live.prepared(root)["authorization"])
        if boundary == "mutation":
            live.recheck(root, auth, compare=lambda a, b: int(a != b))
            auth["live_predecessor"] = live.digest_json(config["snapshot"])
        return auth

    def verify(path):
        if config["native"]:
            return live.verify_databases(path)
        if config.get("invalid_database"):
            raise ValueError("Fixture restricted database verification failed")
        if config.get("verify_signatures"):
            for payload in path.glob("*.sig"):
                history["verify_downloaded_pair"](
                    payload.with_suffix(""), payload, os.environ["SIGNING_SUBKEY"],
                )
        api.apply("after-verifier")
        return config["packages"]

    def prune(*_args, **_kwargs):
        raise AssertionError("Publication preparation must stop before independent pruning")

    history["prune_verified_history"] = prune
    history["retention_count"] = lambda name: config["retention"][name]
    if config.get("false_receipt"):
        archive_pair = history["archive_pair"]

        def wrong_receipt(*args, **kwargs):
            receipt = archive_pair(*args, **kwargs)
            key = config["false_receipt"]
            if key == "signature":
                receipt["assets"].pop(args[1] + ".sig")
            elif key == "digest":
                receipt["assets"][args[1]]["sha256"] = "0" * 64
            else:
                receipt[key] = -1
            return receipt

        history["archive_pair"] = wrong_receipt

    entry = publisher["main"]
    publish = publisher["publish"]
    try:
        signature_guard = ({"verify_downloaded_pair": lambda *_: None}
                           if config.get("mock_signatures") else {})
        history.update(signature_guard)
        with (patch.dict(history["archive_pair"].__globals__, signature_guard),
              patch("http.client.HTTPSConnection", api.connection),
              patch("subprocess.check_output", command),
              patch("subprocess.run", run_command),
              patch.dict(entry.__globals__, {
                  "publish": lambda root, env: publish(
                      root, env, refresh=refresh, verify=verify, history=history, recovery=recovery,
                  )})):
            entry()
    finally:
        api.save()


if __name__ == "__main__":
    drive(sys.argv[1])
