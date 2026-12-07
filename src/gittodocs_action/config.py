"""Environments, API key format and pinned trust stores (no endpoint or key from untrusted input)."""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENVIRONMENTS = ("dev", "prod")
DEFAULT_ENVIRONMENT = "prod"
PRODUCT = "gittodocs-engine"  # M1 Architecture Engine only (ADR-ENG-0014); M2 has its own Action
SUPPORTED_PLATFORMS = ("linux-amd64", "linux-arm64")
KEY_RE = re.compile(r"^gtd_(dev|live|test)_[a-z2-7]{16}_[A-Za-z0-9_-]{43}$")
KEY_ID_RE = re.compile(r"^gtd-release-[0-9]{4}-[0-9]{2}$")
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Environment:
    name: str
    endpoint: str | None
    key_prefixes: tuple
    trust: dict = field(repr=False)
    artifact_hosts: tuple


def _endpoint(value):
    if value is None:
        return None
    if not (isinstance(value, str) and re.fullmatch(r"https://[a-z0-9.-]+(?::443)?", value)):
        raise ConfigError("environment endpoint must be an https origin without path")
    return value


def load_trust_store(path: Path, environment: str) -> dict:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("environment") != environment or not isinstance(doc.get("keys"), dict):
        raise ConfigError(f"trust store {path.name} does not belong to {environment}")
    keys = {}
    for key_id, b64 in doc["keys"].items():
        raw = base64.b64decode(b64, validate=True)
        if not KEY_ID_RE.fullmatch(key_id) or len(raw) != 32:
            raise ConfigError(f"invalid public key {key_id} in {path.name}")
        keys[key_id] = raw
    return keys


def load_environment(name: str, root: Path = ROOT) -> Environment:
    """The pinned configuration of one environment of this Action release."""
    if name not in ENVIRONMENTS:
        raise ConfigError("environment must be dev or prod")
    cfg = json.loads((root / "config" / "environments.json").read_text(encoding="utf-8"))["environments"][name]
    hosts = tuple(cfg["artifact_hosts"])
    if not all(isinstance(h, str) and HOST_RE.fullmatch(h) for h in hosts):
        raise ConfigError("artifact_hosts must be lowercase host names")
    return Environment(name=name, endpoint=_endpoint(cfg["endpoint"]), key_prefixes=tuple(cfg["key_prefixes"]),
                       trust=load_trust_store(root / cfg["trust_store"], name), artifact_hosts=hosts)
