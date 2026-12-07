"""Manifest signature check with two independent Ed25519 verifiers (both must accept)."""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile

from . import ed25519

# DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410) followed by the 32-byte raw key.
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
TRUSTED_OPENSSL = ("/usr/bin/openssl",)


class VerifierUnavailable(Exception):
    """OpenSSL 3 with Ed25519 raw-input verification is not available on the runner."""


def find_openssl(explicit: str | None = None) -> str:
    """Locate OpenSSL 3. The system path first; PATH only as a fallback; LibreSSL/OpenSSL 1.x refused."""
    candidates = [explicit] if explicit else [*TRUSTED_OPENSSL, shutil.which("openssl")]
    for path in candidates:
        if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
            continue
        try:
            out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10, check=False).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        if out.startswith("OpenSSL 3."):
            return path
    raise VerifierUnavailable("OpenSSL 3 is required on the runner to verify the engine signature")


def openssl_verify(openssl: str, public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    pem = (b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(_SPKI_PREFIX + public)
           + b"-----END PUBLIC KEY-----\n")
    with tempfile.TemporaryDirectory(prefix="gtd-sig-") as tmp:
        paths = {}
        for name, data in (("key.pem", pem), ("msg", message), ("sig", signature)):
            paths[name] = os.path.join(tmp, name)
            with open(paths[name], "wb") as fh:
                fh.write(data)
        try:
            res = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", paths["key.pem"], "-rawin",
                                  "-in", paths["msg"], "-sigfile", paths["sig"]],
                                 capture_output=True, timeout=30, check=False, env={"PATH": "/usr/bin:/bin"})
        except (OSError, subprocess.TimeoutExpired):
            raise VerifierUnavailable("OpenSSL signature verification could not run") from None
    return res.returncode == 0


def verify(public: bytes, message: bytes, signature: bytes, openssl: str) -> bool:
    """True only when both verifiers accept; a disagreement is treated as a failure."""
    return ed25519.verify(public, message, signature) and openssl_verify(openssl, public, message, signature)
