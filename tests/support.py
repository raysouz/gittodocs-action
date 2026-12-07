"""Shared test helpers: scripted transport, test environments and OpenSSL discovery (tests only)."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gittodocs_action import config  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "engine-distribution" / "v0"
TEST_ENDPOINT = "https://distribution.test.invalid"
TEST_ARTIFACT_HOST = "artifacts.example.invalid"


def find_test_openssl() -> str | None:
    for cand in (os.environ.get("GITTODOCS_TEST_OPENSSL"), "/usr/bin/openssl",
                 "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                 shutil.which("openssl")):
        if cand and os.path.isfile(cand):
            out = subprocess.run([cand, "version"], capture_output=True, text=True).stdout
            if out.startswith("OpenSSL 3."):
                return cand
    return None


OPENSSL = find_test_openssl()


def contract_trust() -> dict:
    doc = json.loads((FIX / "support" / "test-trust-store.json").read_text())
    return {k: base64.b64decode(v) for k, v in doc.items() if not k.startswith("_")}


def test_environment(name: str, trust: dict | None = None, *, endpoint: str | None = TEST_ENDPOINT,
                     hosts=(TEST_ARTIFACT_HOST,), key_prefixes: tuple | None = None) -> config.Environment:
    """Test-only environment: the pinned prefixes of `name` with a TEST endpoint and TEST keys.

    `key_prefixes` overrides the pinned prefixes only to emulate the synthetic TEST deployment of the
    contract scenarios (keys `gtd_test_`, accepted by no operational deployment).
    """
    real = json.loads((ROOT / "config" / "environments.json").read_text())["environments"][name]
    prefixes = tuple(real["key_prefixes"]) if key_prefixes is None else tuple(key_prefixes)
    return config.Environment(name=name, endpoint=endpoint, key_prefixes=prefixes,
                              trust=dict(contract_trust() if trust is None else trust), artifact_hosts=tuple(hosts))


class ScriptedTransport:
    """Replays scenario responses; records what would have left the runner."""

    def __init__(self, auth: list, downloads: list):
        self.auth, self.dl = list(auth), list(downloads)
        self.calls, self.download_urls = [], []

    def authorize(self, url, headers):
        self.calls.append({"url": url, "headers": dict(headers)})
        if not self.auth:
            return 0, {}, b""
        r = self.auth.pop(0)
        if r["status"] == 0:
            return 0, {}, b""
        body = r.get("body")
        raw = r["raw"] if "raw" in r else (b"" if body is None else json.dumps(body).encode())
        return r["status"], r.get("headers", {}), raw

    def download(self, url):
        self.download_urls.append(url)
        if not self.dl:
            return 0, {}, b""
        r = self.dl.pop(0)
        return r["status"], {}, r.get("content", b"")


def materialize(node):
    """Replace content_file references by base64 (manifests) or raw bytes (artifacts)."""
    if isinstance(node, list):
        return [materialize(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k == "content_file":
            data = (FIX / v).read_bytes()
            out["content"] = base64.b64encode(data).decode() if "manifest" in v else data
        else:
            out[k] = materialize(v)
    return out
