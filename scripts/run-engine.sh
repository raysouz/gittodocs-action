#!/usr/bin/env bash
# gittodocs-action (DIST-04-C/D): runs the verified Git-to-Docs M1 engine OFFLINE against the
# checked-out repository and writes documentation and reports to an output directory outside it.
# Derived from gittodocs-cli action/run.sh (offline path only): the public Action never uses the
# State API and never sends source code, graphs or documentation to the Git-to-Docs SaaS.
#
# Guarantees checked here: the engine runs with GITTODOCS_OFFLINE_ONLY=true and without the API key or
# State API settings in its environment; the repository (HEAD, refs, index, status) is the same before
# and after; the output directory is outside the repository.
#
# Inputs come from INPUT_* variables (see action.yml); GITTODOCS_BIN is the verified engine.
set -euo pipefail

notice() { echo "::notice::$*"; }
warn() { echo "::warning::$*"; }
die() { echo "::error::$*"; exit 1; }

BIN=${GITTODOCS_BIN:?GITTODOCS_BIN is required}
[ -x "$BIN" ] || die "verified engine not found"
EVENT=${GITHUB_EVENT_NAME:-workflow_dispatch}
STRICT=${INPUT_STRICT:-false}
FAIL_ON_INVALID=${INPUT_FAIL_ON_INVALID:-true}
# Nothing secret is given to this step; drop anything that could still reach the engine.
unset INPUT_API_KEY GITTODOCS_API_KEY GITTODOCS_STATE_API_TOKEN GITTODOCS_STATE_API_URL
export GITTODOCS_OFFLINE_ONLY=true

for t in git jq; do command -v "$t" >/dev/null || die "$t is required on the runner"; done
case "$STRICT" in true | false) ;; *) die "strict must be true or false" ;; esac
case "$FAIL_ON_INVALID" in true | false) ;; *) die "fail-on-invalid must be true or false" ;; esac

# --- repository and output directory -----------------------------------------
WS=${GITHUB_WORKSPACE:-$PWD}
target=$WS/${INPUT_WORKING_DIRECTORY:-.}
[ -d "$target" ] || die "working-directory $target does not exist"
REPO=$(GIT_OPTIONAL_LOCKS=0 git -C "$target" rev-parse --show-toplevel 2>/dev/null) || die "working-directory is not a Git checkout (use actions/checkout)"
REPO_LOGICAL=$REPO
REPO=$(cd "$REPO" && pwd -P)
TARGET_LOGICAL=$(cd "$target" && pwd)
[ -f "$REPO/.gittodocs.yaml" ] || die ".gittodocs.yaml not found in $REPO: add it with version: 1 and repository_id"

# The output directory is checked before it is created: creating it inside the repository would
# already modify the working tree.
inside_repo() {
  case "$1/" in "$REPO"/* | "$REPO_LOGICAL"/* | "$TARGET_LOGICAL"/*) return 0 ;; esac
  return 1
}
OUT=${INPUT_OUTPUT_DIRECTORY:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/gittodocs}
case "$OUT" in /*) ;; *) OUT=$PWD/$OUT ;; esac
inside_repo "$OUT" && die "output-directory must be outside the repository ($OUT is inside $REPO)"
if [ -e "$OUT" ]; then
  [ -d "$OUT" ] && [ -z "$(ls -A "$OUT")" ] || die "output-directory $OUT is not empty"
  OUT=$(cd "$OUT" && pwd -P)
  inside_repo "$OUT" && die "output-directory must be outside the repository ($OUT resolves inside $REPO)"
else
  parent=$(dirname "$OUT")
  mkdir -p "$parent"
  parent=$(cd "$parent" && pwd -P)
  inside_repo "$parent/" && die "output-directory must be outside the repository ($parent resolves inside $REPO)"
  OUT=$parent/$(basename "$OUT")
  mkdir "$OUT"
fi
REPORTS=$OUT/reports
DOCS=$OUT/docs
mkdir -p "$REPORTS"
# Published to later steps (guard and upload) before anything can fail.
[ -n "${GITHUB_OUTPUT:-}" ] && echo "output-directory=$OUT" >>"$GITHUB_OUTPUT"

fingerprint() {
  (
    export GIT_OPTIONAL_LOCKS=0
    cd "$REPO"
    git rev-parse HEAD
    git for-each-ref --format='%(refname) %(objectname)'
    git stash list --format='%H' 2>/dev/null || true
    git status --porcelain=v1 --ignored --untracked-files=all
    if [ -f "$(git rev-parse --git-dir)/index" ]; then git hash-object "$(git rev-parse --git-dir)/index"; fi
  ) | git -C "$REPO" hash-object --stdin
}
FP_BEFORE=$(fingerprint)

if [ "$EVENT" = pull_request_target ]; then
  warn "pull_request_target runs with repository secrets: prefer pull_request for code from forks."
fi

# cli <name> -- args...: runs the engine offline, keeps stdout/stderr in reports/<name>.{out,err},
# records the exit code and returns it.
STEPS=$REPORTS/.steps.jsonl
: >"$STEPS"
cli() {
  local name=$1
  shift 2
  local code=0
  env -u GITTODOCS_API_KEY -u GITTODOCS_STATE_API_TOKEN -u GITTODOCS_STATE_API_URL -u INPUT_API_KEY \
    GITTODOCS_OFFLINE_ONLY=true "$BIN" "$@" >"$REPORTS/$name.out" 2>"$REPORTS/$name.err" || code=$?
  jq -cn --arg name "$name" --argjson code "$code" '{step: $name, network: false, exit_code: $code}' >>"$STEPS"
  echo "gittodocs $1 ($name): exit $code"
  return "$code"
}

docs_flags=()
[ -n "${INPUT_LANGUAGE:-}" ] && docs_flags+=(-lang "$INPUT_LANGUAGE")
[ -n "${INPUT_ICONS:-}" ] && docs_flags+=(-icons "$INPUT_ICONS")
validate_flags=()
[ "$STRICT" = true ] && validate_flags+=(-strict)
# validate must render with the same overrides as docs generate, otherwise the generated
# documentation is reported as out of date.
validate_flags+=("${docs_flags[@]+"${docs_flags[@]}"}")

commit_exists() { [ -n "$1" ] && GIT_OPTIONAL_LOCKS=0 git -C "$REPO" cat-file -e "$1^{commit}" 2>/dev/null; }
payload() { if [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -f "$GITHUB_EVENT_PATH" ]; then jq -r "$1 // empty" "$GITHUB_EVENT_PATH"; fi; }

# Base of the diff: the PR base (first parent of the merge commit or pull_request.base.sha), the
# pushed range start, else the parent commit.
BASE=""
case "$EVENT" in
  pull_request | pull_request_target)
    if commit_exists HEAD^2; then BASE=$(git -C "$REPO" rev-parse HEAD^1); else BASE=$(payload .pull_request.base.sha); fi ;;
  push)
    BASE=$(payload .before)
    case "$BASE" in 0000000000000000000000000000000000000000 | "") BASE="" ;; esac ;;
esac
if ! commit_exists "$BASE"; then
  [ -n "$BASE" ] && warn "base commit $BASE is not in the checkout (use actions/checkout with fetch-depth: 0); comparing with the parent commit"
  BASE=""
  commit_exists HEAD^1 && BASE=$(git -C "$REPO" rev-parse HEAD^1)
fi
HEAD_SHA=$(git -C "$REPO" rev-parse HEAD)

echo "Git-to-Docs: offline event=$EVENT commit=$HEAD_SHA base=${BASE:-none}"
env -u GITTODOCS_API_KEY -u INPUT_API_KEY GITTODOCS_OFFLINE_ONLY=true "$BIN" version | tee "$REPORTS/version.out"

FAILED=""
diff_source=none
# --- analysis (offline only) --------------------------------------------------
if [ -n "$BASE" ]; then
  cli diff -- diff -C "$REPO" -from "$BASE" -to HEAD -json && diff_source=commit || FAILED="$FAILED diff"
  cli diff-text -- diff -C "$REPO" -from "$BASE" -to HEAD || true
else
  notice "no base commit (first commit or shallow checkout): diff skipped"
fi
cli docs -- docs generate -C "$REPO" -commit HEAD -out "$DOCS" "${docs_flags[@]+"${docs_flags[@]}"}" || FAILED="$FAILED docs"
vcode=0
cli validate -- validate -C "$REPO" -commit HEAD -docs "$DOCS" -json "${validate_flags[@]+"${validate_flags[@]}"}" || vcode=$?
cli validate-text -- validate -C "$REPO" -commit HEAD -docs "$DOCS" "${validate_flags[@]+"${validate_flags[@]}"}" || true
case "$vcode" in 0 | 5) ;; *) FAILED="$FAILED validate" ;; esac

# --- guarantees ---------------------------------------------------------------
FP_AFTER=$(fingerprint)
[ "$FP_BEFORE" = "$FP_AFTER" ] || die "the repository changed during the analysis (HEAD, refs, index or working tree)"

# --- reports ------------------------------------------------------------------
json_or_null() { if [ -s "$1" ] && jq -e . "$1" >/dev/null 2>&1; then cat "$1"; else echo null; fi; }
diff_json=null
[ "$diff_source" = commit ] && diff_json=$(json_or_null "$REPORTS/diff.out")
docs_json=$(json_or_null "$REPORTS/docs.out")
validate_json=$(json_or_null "$REPORTS/validate.out")
valid=$(jq -r 'if . == null then "false" else (.valid | tostring) end' <<<"$validate_json")
changes=$(jq -r 'if . == null then "unknown" else (.has_architectural_changes | tostring) end' <<<"$diff_json")

jq -n \
  --arg event "$EVENT" --arg environment "${GITTODOCS_ENVIRONMENT:-}" \
  --arg repository "${GITHUB_REPOSITORY:-}" --arg run_id "${GITHUB_RUN_ID:-}" \
  --arg commit "$HEAD_SHA" --arg base "$BASE" --arg diff_source "$diff_source" \
  --arg cli_version "$(head -1 "$REPORTS/version.out")" \
  --arg engine_version "${GITTODOCS_ENGINE_VERSION:-}" --arg release_id "${GITTODOCS_RELEASE_ID:-}" \
  --arg wrapper_version "${GITTODOCS_WRAPPER_VERSION:-}" \
  --arg action_ref "${ACTION_REF:-}" --arg action_repository "${ACTION_REPOSITORY:-}" \
  --arg failed "${FAILED# }" \
  --argjson steps "$(jq -s . "$STEPS")" \
  --argjson diff "$diff_json" --argjson docs "$docs_json" --argjson validate "$validate_json" \
  '{
    schema_version: 1,
    mode: "offline", offline_only: true, state_updated: false, sent_to_saas: false,
    event: $event, environment: $environment,
    repository: $repository, run_id: $run_id, commit: $commit,
    engine: {version: $engine_version, release_id: $release_id, cli_version: $cli_version},
    action: {repository: $action_repository, ref: $action_ref, wrapper_version: $wrapper_version},
    diff: (if $diff == null then {source: $diff_source, base: (if $base == "" then null else $base end)}
           else {source: $diff_source, base: $base,
                 has_architectural_changes: $diff.has_architectural_changes, summary: $diff.summary} end),
    documentation: (if $docs == null then null else {source: $docs.source.kind, views: $docs.documentation.views,
                    components: $docs.documentation.components, relations: $docs.documentation.relations,
                    topology_checksum: $docs.documentation.topology_checksum} end),
    validation: (if $validate == null then null else {valid: $validate.valid, summary: $validate.summary} end),
    repository_untouched: true,
    failed_steps: ($failed | split(" ") | map(select(. != ""))),
    steps: $steps
  }' >"$OUT/report.json"
rm -f "$STEPS"

{
  echo "## Git-to-Docs architecture analysis"
  echo
  echo "| | |"
  echo "|---|---|"
  echo "| Mode | \`offline\` (Git-to-Docs environment: \`${GITTODOCS_ENVIRONMENT:-}\`) |"
  echo "| Event | \`$EVENT\` |"
  echo "| Commit | \`${HEAD_SHA:0:12}\` |"
  echo "| Engine | \`${GITTODOCS_ENGINE_VERSION:-}\` (\`${GITTODOCS_RELEASE_ID:-}\`) |"
  jq -r '"| Architectural changes | " + (if .diff.has_architectural_changes == null then "not compared" elif .diff.has_architectural_changes then "yes: +" + (.diff.summary.nodes_added|tostring) + " / ~" + (.diff.summary.nodes_modified|tostring) + " / -" + (.diff.summary.nodes_removed|tostring) + " components" else "none" end) + " |"' "$OUT/report.json"
  jq -r 'if .documentation == null then "| Documentation | not generated |" else "| Documentation | " + (.documentation.components|tostring) + " components, " + (.documentation.relations|tostring) + " relations; views: " + (.documentation.views | join(", ")) + " |" end' "$OUT/report.json"
  jq -r 'if .validation == null then "| Validation | not run |" else "| Validation | " + (if .validation.valid then "VALID" else "INVALID" end) + " (" + (.validation.summary | to_entries | map(.key + " " + (.value|tostring)) | join(", ")) + ") |" end' "$OUT/report.json"
  echo
  echo "Documentation (\`docs/\`) and reports are in the workflow artifact. The repository was not modified and nothing was sent to Git-to-Docs."
} >"$OUT/summary.md"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$OUT/summary.md" >>"$GITHUB_STEP_SUMMARY"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "valid=$valid"
    echo "has-architectural-changes=$changes"
    echo "report=$OUT/report.json"
  } >>"$GITHUB_OUTPUT"
fi

cat "$REPORTS/validate-text.out" 2>/dev/null || true
[ -z "$FAILED" ] || die "gittodocs steps failed:$FAILED (see reports/*.err)"
if [ "$valid" != true ] && [ "$FAIL_ON_INVALID" = true ]; then
  die "gittodocs validate reported an invalid result (fail-on-invalid: true)"
fi
echo "Git-to-Docs: done (offline). Output: $OUT"
