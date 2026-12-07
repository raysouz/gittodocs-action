"""Authorized download, verification and installation of the M1 engine (DIST-04-B/C/D).

Implements the client rules of gittodocs.identity-licensing.engine-distribution.api.v0 (reference:
gittodocs-contracts tests/support/reference_wrapper.py and `x-gittodocs-wrapper-policy`, pinned in
tests/fixtures/engine-distribution/v0/SOURCE). The wrapper policy of the contract includes:

* D-A1: the Action always selects one environment (default prod). A key whose environment segment that
  deployment never accepts (dev -> `gtd_dev_`, prod -> `gtd_live_`; `gtd_test_` -> none) is refused
  locally with the server outcome (unauthenticated, exit 21) and is never sent (scenario 29). A key
  that passes this check is still authenticated and authorized by the server (scenario 29b).
* D-A2: no cached-engine fallback when the API is unavailable (scenarios 13b/13c): every run needs a
  fresh authorization, so a revoked key or release never runs again.

Decision order:
  1. environment in {dev, prod} (before anything else; default prod, no fallback);
  2. no API key -> skip (on-missing-key: skip) or fail (20); nothing is requested;
  3. runner platform, key format and key environment -> fail before any request;
  4. GET the download authorization (only key, wrapper version, request id and user agent headers);
     retry 429/503/network up to 3 attempts and 500 up to 2, honoring Retry-After up to 30 s;
  5. verify the authorization (schema, product, version, platform, expiry, execute right), the
     manifest signature against the environment's PINNED keys (two verifiers), the manifest schema,
     identity and wrapper compatibility, and the pre-signed URL host;
  6. download, verify size and SHA-256 against the signed manifest; an expired URL (403) leads to
     one new authorization;
  7. extract the archive safely and check the binary (ELF64 of the runner architecture).
The API key and pre-signed URLs never appear in a log line.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import WRAPPER_VERSION, config, signature
from .schema import Validator

MAX_ATTEMPTS = {429: 3, 503: 3, 0: 3, 500: 2}  # 0 = network error or timeout
MAX_RETRY_AFTER = 30
STRIPPED_ENV = ("GITTODOCS_API_KEY", "GITTODOCS_STATE_API_TOKEN", "GITTODOCS_STATE_API_URL", "INPUT_API_KEY")
ELF_MACHINE = {"linux-amd64": 62, "linux-arm64": 183}  # EM_X86_64, EM_AARCH64
ARCHIVE_MEMBERS = {"gittodocs": 268435456, "BUILDINFO.json": 65536}

EXIT_OK = 0
EXIT_MISSING_KEY = 20
EXIT_UNAUTHENTICATED = 21
EXIT_NOT_AUTHORIZED = 22
EXIT_UNAVAILABLE_RELEASE = 23
EXIT_INTEGRITY = 24
EXIT_DISTRIBUTION_UNAVAILABLE = 25
EXIT_INCOMPATIBLE = 26


@dataclass
class Request:
    environment: str
    api_key: str
    engine_version: str
    runner_platform: str
    on_missing_key: str
    run_id: str = "local"


@dataclass
class Outcome:
    decision: str = "fail"  # run | skip | fail
    exit_code: int = EXIT_INCOMPATIBLE
    error: str = ""
    requests: list = field(default_factory=list)
    downloads: int = 0
    log: list = field(default_factory=list)
    release_id: str = ""
    version: str = ""
    engine_path: str = ""
    manifest_sha256: str = ""
    artifact_sha256: str = ""
    key_id: str = ""


class Stop(Exception):
    def __init__(self, exit_code: int, error: str, detail: str = ""):
        super().__init__(error)
        self.exit_code, self.error, self.detail = exit_code, error, detail


def _semver(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def _time(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _strict_json(data: bytes):
    def no_duplicates(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(pairs)
    return json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates,
                      parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))


def _retry_after(headers: dict) -> int:
    value = {k.lower(): v for k, v in (headers or {}).items()}.get("retry-after", "1")
    try:
        return max(0, min(int(value), MAX_RETRY_AFTER))
    except (TypeError, ValueError):
        return 1


class Wrapper:
    def __init__(self, req: Request, env: config.Environment, transport, *, validator: Validator | None = None,
                 openssl: str | None = None, now=None, sleep=None, install_dir: Path | None = None):
        self.req, self.env, self.transport = req, env, transport
        self.v = validator or Validator()
        self.openssl = openssl
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.sleep = sleep or time.sleep
        self.install_dir = Path(install_dir) if install_dir else None
        self.out = Outcome()
        self._secrets = [s for s in (req.api_key, (req.api_key.split("_") + [""] * 4)[3]) if s and len(s) >= 8]

    # --- logging: the key (and its secret part) and every URL are always redacted ---------------
    def redact(self, message: str) -> str:
        for secret in self._secrets:
            message = message.replace(secret, "***")
        return re.sub(r"https?://\S+", "<url redacted>", message)

    def log(self, message: str) -> None:
        self.out.log.append(self.redact(message))

    def run(self) -> Outcome:
        try:
            self._run()
        except Stop as stop:
            self.out.decision, self.out.exit_code, self.out.error = "fail", stop.exit_code, stop.error
            self.log(f"error: {stop.error}" + (f" ({stop.detail})" if stop.detail else ""))
        return self.out

    # --- flow ----------------------------------------------------------------------------------
    def _run(self) -> None:
        req = self.req
        if req.environment not in config.ENVIRONMENTS:
            raise Stop(EXIT_INCOMPATIBLE, "invalid_environment", "environment must be dev or prod")
        if req.on_missing_key not in ("skip", "fail"):
            raise Stop(EXIT_INCOMPATIBLE, "invalid_input", "on-missing-key must be skip or fail")
        if not req.api_key:
            if req.on_missing_key == "skip":
                self.out.decision, self.out.exit_code = "skip", EXIT_OK
                self.log("GITTODOCS_API_KEY is not available (pull requests from forks receive no secrets): "
                         "analysis skipped")
                return
            raise Stop(EXIT_MISSING_KEY, "missing_api_key", "set the api-key input from secrets.GITTODOCS_API_KEY")
        if req.runner_platform not in config.SUPPORTED_PLATFORMS:
            raise Stop(EXIT_UNAVAILABLE_RELEASE, "platform_unsupported", "only Linux X64 and ARM64 runners")
        if req.engine_version != "latest" and not config.SEMVER_RE.fullmatch(req.engine_version):
            raise Stop(EXIT_INCOMPATIBLE, "invalid_input", "engine-version must be X.Y.Z or latest")
        if not config.KEY_RE.fullmatch(req.api_key):
            raise Stop(EXIT_UNAUTHENTICATED, "malformed_api_key")
        if not req.api_key.startswith(self.env.key_prefixes):
            # D-A1: never send a key to an environment that does not accept it (test keys: none).
            raise Stop(EXIT_UNAUTHENTICATED, "unauthenticated",
                       f"the API key is not accepted by the {self.env.name} deployment: nothing is requested")
        if self.env.endpoint is None:
            raise Stop(EXIT_DISTRIBUTION_UNAVAILABLE, "distribution_not_configured",
                       f"the {self.env.name} Distribution API is not published in this Action release")
        reauthorized = False
        while True:
            manifest, artifact, url = self._authorize()
            status, data = self._download(url)
            if status == "ok":
                self._check_artifact(artifact, data)
                break
            if status == "expired" and not reauthorized:
                reauthorized = True
                self.log("download URL expired: requesting a new authorization")
                continue
            raise Stop(EXIT_DISTRIBUTION_UNAVAILABLE,
                       "download_url_expired" if status == "expired" else "artifact_download_failed")
        if self.install_dir is not None:
            self.out.engine_path = str(self._install(data, artifact))
        self.out.decision, self.out.exit_code = "run", EXIT_OK
        self.log(f"verified gittodocs-engine {manifest['version']} ({manifest['release_id']}) for "
                 f"{self.req.runner_platform}; it runs offline")

    def _path(self) -> str:
        r = self.req
        return (f"/v1/products/{config.PRODUCT}/releases/{r.engine_version}/platforms/{r.runner_platform}"
                f"/download-authorization")

    def _request(self):
        rid = f"gtd-{uuid.uuid4().hex[:16]}-{self.req.run_id}"[:128]
        headers = {"Authorization": f"Bearer {self.req.api_key}", "Gittodocs-Wrapper-Version": WRAPPER_VERSION,
                   "X-Request-Id": rid, "User-Agent": f"gittodocs-action/{WRAPPER_VERSION}"}
        path = self._path()
        self.out.requests.append({"method": "GET", "path": path, "headers": sorted(headers)})
        status, resp_headers, body = self.transport.authorize(self.env.endpoint + path, headers)
        return status, resp_headers, body, rid

    def _authorize(self):
        attempts: dict = {}
        expired_once = False
        while True:
            status, headers, raw, rid = self._request()
            try:
                body = _strict_json(raw) if raw else None
            except (ValueError, UnicodeDecodeError):
                body = None
            if status == 200:
                if not self.v.valid("DownloadAuthorization", body):
                    raise Stop(EXIT_INCOMPATIBLE, "malformed_response")
                if any(s in json.dumps(body) for s in self._secrets):
                    raise Stop(EXIT_INCOMPATIBLE, "malformed_response", "the response echoed the API key")
                if _time(body["expires_at"]) <= self.now():
                    if expired_once:
                        raise Stop(EXIT_DISTRIBUTION_UNAVAILABLE, "authorization_expired")
                    expired_once = True
                    self.log("authorization already expired: requesting a new one")
                    continue
                return self._verify(body)
            if status != 0 and not self.v.valid("Problem", body):
                raise Stop(EXIT_INCOMPATIBLE, "malformed_response", f"HTTP {status}")
            code = body["code"] if body else "network_error"
            request_id = (body or {}).get("request_id") or rid
            if status in MAX_ATTEMPTS:
                attempts[status] = attempts.get(status, 0) + 1
                if attempts[status] < MAX_ATTEMPTS[status]:
                    wait = _retry_after(headers)
                    self.log(f"distribution API {status} ({code}, request {request_id}): retrying in {wait}s")
                    self.sleep(wait)
                    continue
                # D-A2: no cached engine is looked up; only a new authorization may start a run.
                self.log("distribution API unavailable: a cached engine never replaces a new authorization")
                raise Stop(EXIT_DISTRIBUTION_UNAVAILABLE, code, f"request {request_id}")
            if status == 401:
                raise Stop(EXIT_UNAUTHENTICATED, code, f"invalid, expired or revoked API key (request {request_id})")
            if status == 403:
                raise Stop(EXIT_NOT_AUTHORIZED, code, f"request {request_id}")
            if status in (404, 410):
                raise Stop(EXIT_UNAVAILABLE_RELEASE, code, f"request {request_id}")
            if status == 422:
                raise Stop(EXIT_INCOMPATIBLE if code == "wrapper_unsupported" else EXIT_UNAVAILABLE_RELEASE, code)
            raise Stop(EXIT_INCOMPATIBLE, code, f"HTTP {status}")

    def _verify(self, body: dict):
        req = self.req
        ref = body["release"]
        if ref["product"] != config.PRODUCT:
            raise Stop(EXIT_INTEGRITY, "authorization_mismatch")
        ent = body.get("entitlement") or {}
        if ent.get("product", config.PRODUCT) != config.PRODUCT:
            raise Stop(EXIT_INTEGRITY, "authorization_mismatch", "entitlement of another product")
        rights = ent.get("rights")
        if rights is not None and "execute" not in rights:
            raise Stop(EXIT_NOT_AUTHORIZED, "execute_not_granted")
        if ref["platform"] != req.runner_platform or (req.engine_version != "latest"
                                                      and ref["version"] != req.engine_version):
            raise Stop(EXIT_INTEGRITY, "authorization_mismatch")
        manifest, raw = self._manifest(body["manifest"])
        if (manifest["release_id"] != ref["release_id"] or manifest["version"] != ref["version"]
                or manifest["product"] != ref["product"]):
            raise Stop(EXIT_INTEGRITY, "manifest_mismatch")
        if _semver(manifest["compatibility"]["min_wrapper_version"]) > _semver(WRAPPER_VERSION):
            raise Stop(EXIT_INCOMPATIBLE, "wrapper_unsupported", "upgrade the gittodocs-action version")
        artifacts = [a for a in manifest["artifacts"] if a["platform"] == req.runner_platform]
        if len(artifacts) != 1:
            raise Stop(EXIT_INTEGRITY, "artifact_not_in_manifest")
        expected = f"gittodocs-engine-{manifest['version']}-{req.runner_platform}.tar.gz"
        if artifacts[0]["name"] != expected:
            raise Stop(EXIT_INTEGRITY, "artifact_not_in_manifest", "artifact name does not match the release")
        url = self._download_url(body["download"])
        for notice in body.get("notices", []):
            self.log(f"notice {notice['code']}: {notice['message']}")
        self.out.release_id, self.out.version = manifest["release_id"], manifest["version"]
        self.out.manifest_sha256 = hashlib.sha256(raw).hexdigest()
        return manifest, artifacts[0], url

    def _download_url(self, download: dict) -> str:
        url = download["url"]
        parts = urlsplit(url)
        if (parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443)
                or (parts.hostname or "") not in self.env.artifact_hosts):
            raise Stop(EXIT_INTEGRITY, "download_url_untrusted", "pre-signed URL outside the pinned artifact hosts")
        if _time(download["expires_at"]) <= self.now():
            raise Stop(EXIT_DISTRIBUTION_UNAVAILABLE, "download_url_expired")
        return url

    def _manifest(self, signed: dict):
        try:
            raw = base64.b64decode(signed["content"], validate=True)
            sig = base64.b64decode(signed["signature"]["value"], validate=True)
        except ValueError:
            raise Stop(EXIT_INCOMPATIBLE, "malformed_manifest") from None
        key_id = signed["signature"]["key_id"]
        public = self.env.trust.get(key_id)
        if public is None:
            raise Stop(EXIT_INTEGRITY, "unknown_signing_key", f"{key_id} is not pinned for {self.env.name}")
        try:
            openssl = signature.find_openssl(self.openssl)
            ok = signature.verify(public, raw, sig, openssl)
        except signature.VerifierUnavailable as exc:
            raise Stop(EXIT_INCOMPATIBLE, "verifier_unavailable", str(exc)) from None
        if not ok:
            raise Stop(EXIT_INTEGRITY, "invalid_signature")
        try:
            manifest = _strict_json(raw)
        except (ValueError, UnicodeDecodeError):
            raise Stop(EXIT_INCOMPATIBLE, "malformed_manifest") from None
        if not self.v.valid("ReleaseManifest", manifest):
            raise Stop(EXIT_INCOMPATIBLE, "malformed_manifest")
        if manifest["signing"]["key_id"] != key_id:
            raise Stop(EXIT_INTEGRITY, "signing_key_mismatch")
        self.out.key_id = key_id
        return manifest, raw

    def _download(self, url: str):
        retried = False
        while True:
            self.out.downloads += 1
            status, _headers, data = self.transport.download(url)
            if status == 200:
                return "ok", data
            if status == 403:
                return "expired", b""
            if not retried and status in (0, 500, 503):
                retried = True
                self.log(f"artifact download {status}: retrying once")
                continue
            return "failed", b""

    def _check_artifact(self, artifact: dict, data: bytes) -> None:
        if len(data) != artifact["size"] or hashlib.sha256(data).hexdigest() != artifact["sha256"]:
            # The bytes are discarded and never written or executed.
            raise Stop(EXIT_INTEGRITY, "digest_mismatch")
        self.out.artifact_sha256 = artifact["sha256"]

    # --- installation ---------------------------------------------------------------------------
    def _install(self, data: bytes, artifact: dict) -> Path:
        platform = self.req.runner_platform
        files = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                for m in tar.getmembers():
                    if m.name not in ARCHIVE_MEMBERS or not m.isreg() or m.name in files:
                        raise Stop(EXIT_INTEGRITY, "unexpected_archive_content", "only gittodocs and BUILDINFO.json")
                    if m.size > ARCHIVE_MEMBERS[m.name]:
                        raise Stop(EXIT_INTEGRITY, "unexpected_archive_content", f"{m.name} too large")
                    files[m.name] = tar.extractfile(m).read()
        except (tarfile.TarError, OSError, EOFError):
            raise Stop(EXIT_INTEGRITY, "unexpected_archive_content", "not a gzip tar archive") from None
        entry = artifact["entrypoint"]
        binary = files.get(entry)
        if binary is None:
            raise Stop(EXIT_INTEGRITY, "unexpected_archive_content", f"{entry} missing")
        if (len(binary) < 20 or binary[:4] != b"\x7fELF" or binary[4] != 2 or binary[5] != 1
                or int.from_bytes(binary[18:20], "little") != ELF_MACHINE[platform]):
            raise Stop(EXIT_INCOMPATIBLE, "binary_platform_mismatch", f"engine is not an ELF64 binary for {platform}")
        # BUILDINFO.json travels inside the signed, digest-checked archive: it binds the binary to the
        # release identity (version, platform, product, binary digest).
        try:
            info = _strict_json(files["BUILDINFO.json"])
        except KeyError:
            raise Stop(EXIT_INTEGRITY, "unexpected_archive_content", "BUILDINFO.json missing") from None
        except (ValueError, UnicodeDecodeError):
            raise Stop(EXIT_INTEGRITY, "unexpected_archive_content", "BUILDINFO.json is not JSON") from None
        expected = {"version": self.out.version, "platform": platform, "product": config.PRODUCT,
                    "entrypoint": entry, "binary_sha256": hashlib.sha256(binary).hexdigest(),
                    "binary_size": len(binary)}
        if not isinstance(info, dict) or any(info.get(k) != v for k, v in expected.items()):
            raise Stop(EXIT_INTEGRITY, "manifest_mismatch", "BUILDINFO does not match the release and binary")
        dest = self.install_dir / self.out.version / platform
        dest.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(dest, 0o700)
        path = dest / entry
        tmp = dest / f".{entry}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(fd, "wb") as fh:
            fh.write(binary)
        os.replace(tmp, path)
        if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(binary).digest():
            raise Stop(EXIT_INTEGRITY, "install_mismatch")
        os.chmod(path, stat.S_IRWXU)
        return path
