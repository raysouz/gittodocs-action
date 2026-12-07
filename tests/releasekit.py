"""Builds signed TEST releases (ephemeral Ed25519 keys via OpenSSL 3) and scripted API responses."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from support import OPENSSL, TEST_ARTIFACT_HOST

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
ELF = {"linux-amd64": 62, "linux-arm64": 183}
KEY = "gtd_dev_abcdefghij234567_" + "S3cr3tPartForTestsOnly0123456789abcdefghijk"[:43]
LIVE_KEY = "gtd_live_abcdefghij234567_" + "L" * 43


class TestSigner:
    def __init__(self, key_id: str = "gtd-release-0000-90"):
        self.key_id = key_id
        self.dir = Path(tempfile.mkdtemp(prefix="gtd-test-key-"))
        self.pem = self.dir / "key.pem"
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(self.pem)], check=True,
                       capture_output=True)
        der = subprocess.run([OPENSSL, "pkey", "-in", str(self.pem), "-pubout", "-outform", "DER"], check=True,
                             capture_output=True).stdout
        self.public = der[-32:]

    def sign(self, data: bytes) -> bytes:
        msg = self.dir / "msg"
        msg.write_bytes(data)
        return subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", str(self.pem), "-rawin", "-in", str(msg)],
                              check=True, capture_output=True).stdout


def fake_elf(platform: str, size: int = 4096) -> bytes:
    head = bytearray(b"\x7fELF\x02\x01\x01" + b"\x00" * 9)
    head += (2).to_bytes(2, "little") + ELF[platform].to_bytes(2, "little")
    return bytes(head) + b"\x00" * (size - len(head))


def tarball(members: dict, *, links: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            tar.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return buf.getvalue()


def package(version: str, platform: str, binary: bytes | None = None, buildinfo: dict | None = None) -> bytes:
    binary = fake_elf(platform) if binary is None else binary
    info = {"binary_sha256": hashlib.sha256(binary).hexdigest(), "binary_size": len(binary), "entrypoint": "gittodocs",
            "platform": platform, "product": "gittodocs-engine", "schema_version": 1, "version": version,
            **(buildinfo or {})}
    return tarball({"gittodocs": binary, "BUILDINFO.json": json.dumps(info).encode()})


def manifest(version: str, packages: dict, key_id: str, *, release_id: str = "rel_01JFD0TEST00000000000A0921",
             min_wrapper: str = "0.1.0") -> bytes:
    doc = {"manifest_version": 1, "product": "gittodocs-engine", "release_id": release_id, "version": version,
           "source_commit": "e" * 40, "created_at": "2026-12-06T11:00:00Z",
           "components": {"analyzer": version, "generator": "1.19.0", "state_api_contract": "v0"},
           "compatibility": {"min_wrapper_version": min_wrapper, "distribution_contract": 0},
           "signing": {"algorithm": "ed25519", "key_id": key_id},
           "artifacts": [{"platform": p, "name": f"gittodocs-engine-{version}-{p}.tar.gz", "format": "tar.gz",
                          "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "entrypoint": "gittodocs"}
                         for p, data in sorted(packages.items())]}
    return json.dumps(doc, indent=2).encode()


def authorization(manifest_bytes: bytes, sig: bytes, key_id: str, version: str, platform: str, *,
                  release_id: str = "rel_01JFD0TEST00000000000A0921", host: str = TEST_ARTIFACT_HOST,
                  rights=("download", "execute"), expires: timedelta = timedelta(minutes=5)) -> dict:
    exp = (NOW + expires).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"authorization_id": "dla_01JFD0TEST0000000000000001", "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": exp,
            "release": {"release_id": release_id, "product": "gittodocs-engine", "version": version,
                        "platform": platform, "status": "active"},
            "manifest": {"encoding": "base64", "content": base64.b64encode(manifest_bytes).decode(),
                         "signature": {"algorithm": "ed25519", "key_id": key_id,
                                       "value": base64.b64encode(sig).decode()}},
            "download": {"method": "GET", "expires_at": exp,
                         "url": f"https://{host}/releases/{release_id}/gittodocs-engine-{version}-{platform}.tar.gz"
                                "?X-Amz-Expires=300&X-Amz-Signature=deadbeef"}}
    if rights is not None:
        body["entitlement"] = {"product": "gittodocs-engine", "rights": list(rights), "license_status": "active"}
    return body


def ok(body: dict) -> dict:
    return {"status": 200, "headers": {"Cache-Control": "no-store"}, "body": body}


def problem(status: int, code: str, **headers) -> dict:
    return {"status": status, "headers": headers,
            "body": {"type": "about:blank", "title": code, "status": status, "code": code, "request_id": "req-x"}}
