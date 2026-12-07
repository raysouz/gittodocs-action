"""Command line of the Action steps (python3 -I, standard library only).

  fetch  authorize, download, verify and install the engine; writes step outputs
  guard  refuse outputs that contain the API key (they are deleted and nothing is uploaded)

Inputs arrive as environment variables set by action.yml from `inputs.*` (never interpolated into a
shell script). The API key is masked before any other output line.
"""
from __future__ import annotations

import os
import platform as host
import shutil
import sys
from pathlib import Path

from . import WRAPPER_VERSION, config
from .http import HttpsTransport
from .wrapper import EXIT_INCOMPATIBLE, Request, Wrapper

RUNNER_PLATFORMS = {("Linux", "X64"): "linux-amd64", ("Linux", "ARM64"): "linux-arm64"}
MACHINES = {"linux-amd64": ("x86_64", "amd64"), "linux-arm64": ("aarch64", "arm64")}


def runner_platform(env) -> str:
    plat = RUNNER_PLATFORMS.get((env.get("RUNNER_OS", ""), env.get("RUNNER_ARCH", "")), "unsupported")
    if plat != "unsupported" and (host.system() != "Linux" or host.machine().lower() not in MACHINES[plat]):
        return "unsupported"
    return plat


def _emit(path: str, values: dict) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        for k, v in values.items():
            if "\n" in str(v):
                raise ValueError("output values are single-line")
            fh.write(f"{k}={v}\n")


def _on_missing_key(env) -> str:
    value = env.get("INPUT_ON_MISSING_KEY", "").strip()
    if value:
        return value
    return "skip" if env.get("GITHUB_EVENT_NAME", "") in ("pull_request", "pull_request_target") else "fail"


def fetch(env=None, *, environment_loader=config.load_environment, transport=None, openssl=None) -> int:
    env = dict(os.environ if env is None else env)
    key = env.get("INPUT_API_KEY", "").strip()
    if key and env.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{key}", flush=True)
    environment = env.get("INPUT_ENVIRONMENT", "").strip() or config.DEFAULT_ENVIRONMENT
    if environment not in config.ENVIRONMENTS:
        # Checked before anything else; no fallback to another environment.
        print("::error::gittodocs-action: environment must be dev or prod (exit 26, invalid_environment)")
        _emit(env.get("GITHUB_OUTPUT", ""), {"skipped": "false", "exit-code": EXIT_INCOMPATIBLE})
        return EXIT_INCOMPATIBLE
    try:
        selected = environment_loader(environment)
    except (config.ConfigError, OSError, ValueError, KeyError) as exc:
        print(f"::error::gittodocs-action: invalid {environment} configuration in this Action release ({exc})")
        return EXIT_INCOMPATIBLE
    req = Request(environment=environment, api_key=key, engine_version=env.get("INPUT_ENGINE_VERSION", "").strip()
                  or "latest", runner_platform=runner_platform(env), on_missing_key=_on_missing_key(env),
                  run_id=env.get("GITHUB_RUN_ID", "local"))
    install = Path(env.get("RUNNER_TEMP") or "/tmp") / "gittodocs-engine"
    w = Wrapper(req, selected, transport or HttpsTransport(), openssl=openssl, install_dir=install)
    out = w.run()
    for line in out.log:
        print(f"gittodocs-action: {line}")
    ran = out.decision == "run"
    _emit(env.get("GITHUB_OUTPUT", ""), {
        "skipped": str(out.decision == "skip").lower(), "exit-code": out.exit_code,
        # Release identity is published only for an engine that was verified and installed.
        "engine-path": out.engine_path if ran else "", "engine-version": out.version if ran else "",
        "release-id": out.release_id if ran else "",
        "environment": environment, "wrapper-version": WRAPPER_VERSION})
    if out.decision == "fail":
        print(f"::error::gittodocs-action {WRAPPER_VERSION}: {out.error} (exit {out.exit_code}; "
              f"environment {environment}). See README, section Troubleshooting.")
    return out.exit_code


def guard(env=None) -> int:
    """Delete the outputs and fail when the API key (or its secret part) appears in any of them."""
    env = dict(os.environ if env is None else env)
    key = env.get("INPUT_API_KEY", "").strip()
    out = Path(env.get("GITTODOCS_OUTPUT_DIRECTORY", ""))
    if not key or not out.is_dir():
        return 0
    needles = [key.encode()] + ([key.split("_")[3].encode()] if len(key.split("_")) > 3 else [])
    for path in out.rglob("*"):
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            if any(n and n in data for n in needles):
                shutil.rmtree(out)
                out.mkdir()
                print("::error::gittodocs-action: the API key appeared in the outputs; they were deleted and nothing "
                      "is uploaded")
                return 24
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["fetch"]:
        return fetch()
    if argv == ["guard"]:
        return guard()
    print("usage: gittodocs-action.py fetch|guard", file=sys.stderr)
    return 2
