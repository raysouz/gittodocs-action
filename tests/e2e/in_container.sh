#!/usr/bin/env bash
# E2E (TEST only) inside a Linux runner-like container started with --network none:
# TLS stub of the Distribution API + private storage on loopback, a "test edition" of the Action
# (pinned config replaced by the TEST endpoint and the TEST release key), the REAL M1 engine
# packages, and a sample repository. Writes /results/<platform>.json for the host-side assertions.
set -uo pipefail
case "$(uname -m)" in aarch64) ARCH=ARM64; PLATFORM=linux-arm64 ;; x86_64) ARCH=X64; PLATFORM=linux-amd64 ;; *) exit 3 ;; esac
T=$(mktemp -d)

# --- TLS for the reserved test names, resolved to loopback ---------------------------------
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=gittodocs-e2e-ca" -keyout "$T/ca.key" -out "$T/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=distribution.test.invalid" -keyout "$T/srv.key" -out "$T/srv.csr" 2>/dev/null
printf 'subjectAltName=DNS:distribution.test.invalid,DNS:artifacts.example.invalid\n' >"$T/san.ext"
openssl x509 -req -in "$T/srv.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" -CAcreateserial -days 1 -extfile "$T/san.ext" -out "$T/srv.crt" 2>/dev/null
cp "$T/ca.crt" /usr/local/share/ca-certificates/gittodocs-e2e.crt && update-ca-certificates >/dev/null 2>&1
echo "127.0.0.1 distribution.test.invalid artifacts.example.invalid" >>/etc/hosts
python3 -I /action/tests/e2e/stub_api.py /release "$T/srv.crt" "$T/srv.key" >"$T/keys.json" 2>"$T/stub.err" &
for _ in $(seq 50); do [ -s "$T/keys.json" ] && break; sleep 0.1; done

# --- test edition of the Action (only config/ and trust/ differ from the reviewed source) ----
ACTION=$T/action
mkdir -p "$ACTION" && cp -R /action/action.yml /action/src /action/scripts /action/contract /action/config /action/trust "$ACTION/"
python3 -I - "$ACTION" /release/test-trust-store.json <<'PY'
import json, sys
root, ts = sys.argv[1], json.load(open(sys.argv[2]))
cfg = json.load(open(f"{root}/config/environments.json"))
cfg["environments"]["dev"].update(endpoint="https://distribution.test.invalid", artifact_hosts=["artifacts.example.invalid"])
json.dump(cfg, open(f"{root}/config/environments.json", "w"))
keys = {k: v for k, v in ts.items() if not k.startswith("_")}
json.dump({"schema": "gittodocs.action.trust-store.v1", "environment": "dev", "keys": keys}, open(f"{root}/trust/dev.json", "w"))
PY

# --- sample repository ----------------------------------------------------------------------
REPO=$T/ws/sample
mkdir -p "$REPO" && cd "$REPO" && git init -q && git config user.email e2e@example.invalid && git config user.name e2e
printf 'version: 1\nrepository_id: e2e-sample\n' >.gittodocs.yaml
git add . && git commit -qm init
cat >compose.yaml <<'YML'
services:
  api:
    image: example/api:1.0
    depends_on: [db]
  db:
    image: postgres:16
YML
git add . && git commit -qm "add services"
REPO_FP_BEFORE=$(git rev-parse HEAD; git status --porcelain --ignored)
key() { python3 -I -c 'import json,sys; print([k for k in json.load(open(sys.argv[1])) if k.startswith("gtd_dev_"+sys.argv[2])][0])' "$T/keys.json" "$1"; }

fetch() {  # fetch <case> <key> <environment> [version]
  local name=$1 out="$T/$1.out" log="$T/$1.log" code
  : >"$out"
  env -i PATH=/usr/bin:/bin HOME="$T" GITHUB_ACTIONS=true GITHUB_EVENT_NAME=push GITHUB_RUN_ID=1 \
    RUNNER_OS=Linux RUNNER_ARCH=$ARCH RUNNER_TEMP="$T/runner-${RUNNER_NAME:-$name}" GITHUB_OUTPUT="$out" \
    GITHUB_ACTION_PATH="$ACTION" INPUT_API_KEY="$2" INPUT_ENVIRONMENT="$3" INPUT_ENGINE_VERSION="${4:-0.21.0}" \
    python3 -I "$ACTION/src/gittodocs-action.py" fetch >"$log" 2>&1
  code=$?
  python3 -I - "$name" "$code" "$out" "$log" >>"$T/cases.jsonl" <<'PY'
import json, sys
name, code, out, log = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
outs = dict(l.split("=", 1) for l in open(out).read().splitlines() if "=" in l)
print(json.dumps({"case": name, "exit": code, "outputs": outs, "log": open(log).read()}))
PY
}

VALID=$(key valid)
fetch valid "$VALID" dev
RUNNER_NAME=valid fetch valid-rerun "$VALID" dev
fetch latest "$VALID" dev latest
fetch revoked "$(key revoked)" dev
fetch tampered-package "$(key tamper)" dev
fetch rogue-signature "$(key rogue)" dev
fetch rate-limited "$(key ratelimit)" dev
fetch redirect "$(key redirect)" dev
fetch execute-missing "$(key noexec)" dev
fetch api-down "$(key down)" dev
fetch unknown-release "$VALID" dev 9.9.9
fetch dev-key-on-prod "$VALID" prod
fetch default-prod "$VALID" ""
fetch invalid-environment "$VALID" staging

# --- run the verified real engine offline (no network in this container) ------------------
ENGINE=$(sed -n 's/^engine-path=//p' "$T/valid.out")
OUTFILE=$T/run.out; : >"$OUTFILE"
env -i PATH=/usr/bin:/bin HOME="$T" GITHUB_EVENT_NAME=push GITHUB_WORKSPACE="$T/ws" RUNNER_TEMP="$T/runner-run" \
  GITHUB_OUTPUT="$OUTFILE" GITTODOCS_BIN="$ENGINE" GITTODOCS_ENVIRONMENT=dev GITTODOCS_ENGINE_VERSION=0.21.0 \
  GITTODOCS_RELEASE_ID="$(sed -n 's/^release-id=//p' "$T/valid.out")" GITTODOCS_WRAPPER_VERSION=1.0.0 \
  INPUT_WORKING_DIRECTORY=sample GITTODOCS_STATE_API_TOKEN=must-not-reach-engine \
  bash "$ACTION/scripts/run-engine.sh" >"$T/run.log" 2>&1
RUN_EXIT=$?
OUTDIR=$(sed -n 's/^output-directory=//p' "$OUTFILE")
env -i PATH=/usr/bin:/bin INPUT_API_KEY="$VALID" GITTODOCS_OUTPUT_DIRECTORY="$OUTDIR" \
  python3 -I "$ACTION/src/gittodocs-action.py" guard >"$T/guard.log" 2>&1
GUARD_EXIT=$?
cd "$REPO" && REPO_FP_AFTER=$(git rev-parse HEAD; git status --porcelain --ignored)

python3 -I - "$PLATFORM" "$T" "$RUN_EXIT" "$GUARD_EXIT" "$OUTDIR" "$ENGINE" \
  "$([ "$REPO_FP_BEFORE" = "$REPO_FP_AFTER" ] && echo true || echo false)" "$VALID" >"/results/$PLATFORM.json" <<'PY'
import hashlib, json, os, subprocess, sys
plat, t, run_exit, guard_exit, outdir, engine, untouched, key = sys.argv[1:9]
cases = [json.loads(l) for l in open(f"{t}/cases.jsonl")]
files = sorted(os.path.relpath(os.path.join(d, f), outdir) for d, _, fs in os.walk(outdir) for f in fs) if outdir else []
blob = b"".join(open(os.path.join(outdir, f), "rb").read() for f in files) if outdir else b""
file_out = subprocess.run(["file", "-b", engine], capture_output=True, text=True).stdout.strip() if engine else ""
print(json.dumps({
    "platform": plat, "uname": os.uname().machine, "cases": cases,
    "run": {"exit": int(run_exit), "log": open(f"{t}/run.log").read(), "outputs": open(f"{t}/run.out").read(),
            "report": json.load(open(f"{outdir}/report.json")) if outdir and os.path.exists(f"{outdir}/report.json") else None,
            "files": files, "key_in_outputs": key.encode() in blob, "state_token_in_outputs": b"must-not-reach-engine" in blob},
    "guard_exit": int(guard_exit), "repository_untouched": untouched == "true",
    "engine": {"path": engine, "file": file_out,
               "sha256": hashlib.sha256(open(engine, "rb").read()).hexdigest() if engine else ""},
    "network_interfaces": sorted(os.listdir("/sys/class/net")),
}, indent=1))
PY
