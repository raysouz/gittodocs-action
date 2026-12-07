# Git-to-Docs Architecture Engine — GitHub Action (M1)

> **Status: pre-release.** No public version is published yet and the Git-to-Docs Distribution API
> endpoints are not configured in this source. Until `v1` is released, every run fails closed with
> exit code `25` (`distribution_not_configured`). Do not reference this repository from production
> workflows before the `v1` release notes say so.

Git-to-Docs turns the infrastructure and service definitions in your repository (Terraform, Docker
Compose, OpenAPI and more) into architecture documentation (Markdown + Mermaid `architecture-beta`
diagrams) and validation reports.

This Action:

1. asks the Git-to-Docs **Distribution API** for the M1 Architecture Engine your API key is entitled to;
2. downloads it from private storage with a short-lived URL;
3. verifies the **signed release manifest** (Ed25519, public keys pinned in this Action — never taken
   from the API), then the package **size and SHA-256**, then the binary platform;
4. runs the engine **offline on your runner** and uploads documentation and reports as a **workflow
   artifact**.

**Your source code, graphs and documentation never leave the runner.** The only request carries your
API key, the engine version, the runner platform, the Action version and a request id.

## Quick start

1. Get an API key for the right Git-to-Docs environment (`gtd_live_…` for `prod`, `gtd_dev_…` for `dev`).
2. Store it as a repository or organization secret named **`GITTODOCS_API_KEY`**
   (*Settings → Secrets and variables → Actions → New repository secret*).
3. Add `.gittodocs.yaml` to the repository root:

   ```yaml
   version: 1
   repository_id: my-service
   ```

4. Add a workflow (production, the default environment):

   ```yaml
   name: architecture
   on:
     push:
       branches: [main]
     pull_request:
   permissions:
     contents: read
   jobs:
     docs:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v4
           with:
             fetch-depth: 0
         - uses: raysouz/gittodocs-action@v1
           with:
             api-key: ${{ secrets.GITTODOCS_API_KEY }}
             engine-version: 0.21.0
   ```

More examples: [`examples/`](examples/) — DEV environment, pull requests from forks, scheduled runs and
using the outputs.

## Inputs

| Input | Default | Description |
|---|---|---|
| `api-key` | — | Git-to-Docs API key. Pass `${{ secrets.GITTODOCS_API_KEY }}`. Masked; sent only to the Distribution API of the selected environment; never given to the engine. |
| `environment` | `prod` | `dev` or `prod`. **No fallback** between environments: a key of another environment is refused before any request. Any other value fails with exit `26`. |
| `engine-version` | `latest` | Exact engine version `X.Y.Z` (recommended) or `latest`. Independent of the Action version. |
| `on-missing-key` | `skip` on `pull_request`, else `fail` | What to do when `api-key` is empty (pull requests from forks receive no secrets). |
| `working-directory` | `.` | Repository to analyze, relative to `GITHUB_WORKSPACE`; must contain `.gittodocs.yaml`. |
| `output-directory` | `$RUNNER_TEMP/gittodocs` | Must be outside the repository and empty. |
| `language` | from `.gittodocs.yaml`, else `pt-BR` | `pt-BR` or `en`. |
| `icons` | from `.gittodocs.yaml`, else `logos` | `logos` or `builtin`. |
| `strict` | `false` | Treat validation warnings as failures. |
| `fail-on-invalid` | `true` | Fail when the validation result is invalid. |
| `upload-artifact` | `true` | Upload the output directory as a workflow artifact. |
| `artifact-name` | `gittodocs-architecture` | Artifact name. |
| `retention-days` | `0` | Artifact retention (0 = repository default). |

There is deliberately **no** input to change the API endpoint, the trusted keys or the engine binary.

## Outputs

`skipped`, `environment`, `engine-version`, `release-id`, `valid`, `has-architectural-changes`,
`output-directory`, `report` (path of `report.json`). `engine-version` and `release-id` are set only
when a verified engine ran.

## Artifacts

The artifact (`gittodocs-architecture` by default) contains:

- `docs/` — generated documentation (`README.md`, Mermaid views);
- `report.json` — machine-readable result (`mode: offline`, `sent_to_saas: false`, engine version and
  release id, diff and validation summary);
- `summary.md` — also written to the job summary;
- `reports/` — raw engine output per step.

Before the upload the Action checks every output file for the API key; if it is found, the outputs are
deleted, nothing is uploaded and the step fails.

## Minimum permissions

`contents: read` is enough. Uploading the artifact needs no `GITHUB_TOKEN` permission. The Action never
writes to the repository; you decide whether to commit the generated documentation. No GitHub App
installation is needed.

## Versions

- **Action:** `raysouz/gittodocs-action@v1` follows compatible releases; `@v1.0.0` is immutable. For the
  strongest guarantee pin the commit SHA and keep the tag as a comment
  (`uses: raysouz/gittodocs-action@<sha> # v1.0.0`).
- **Engine:** chosen by `engine-version`, independently of the Action version. To upgrade the engine,
  change `engine-version` only; to upgrade the Action, change the `uses:` reference only. A release that
  needs a newer Action fails with exit `26` (`wrapper_unsupported`).

## Exit codes and troubleshooting

Codes 20–26 come from the download and verification step; the analysis step exits 0 or 1.

| Code | Meaning | What to check |
|---|---|---|
| 0 | success (or skipped, see `skipped`) | — |
| 1 | analysis step: an engine step failed or the result is invalid with `fail-on-invalid: true` | `reports/*.err` and `report.json` in the artifact |
| 20 | API key missing | secret `GITTODOCS_API_KEY` exists and is passed as `api-key` |
| 21 | authentication | key invalid, expired or revoked, or of another environment (`gtd_dev_` needs `environment: dev`) |
| 22 | not authorized | license, product (M1), version or `execute` right not granted |
| 23 | release or platform unavailable | `engine-version`, Linux X64/ARM64 runner |
| 24 | integrity or authenticity | download, manifest or signature verification failed — **do not retry blindly**; report it |
| 25 | distribution unavailable | temporary outage, rate limit, or endpoint not configured in this Action release |
| 26 | incompatible | invalid input (e.g. `environment`), Action too old for the release, OpenSSL 3 missing |

Errors show only the error code, the request id and the versions — never the key or download URLs.

## Security and privacy

- Requires a Linux runner (X64 or ARM64) with `python3`, `git`, `jq` and OpenSSL 3 (GitHub-hosted
  `ubuntu-*` runners have them). macOS and Windows runners are refused (exit `23`).
- The manifest signature must be accepted by **two independent Ed25519 verifiers** (the runner's
  OpenSSL 3 and a standard-library RFC 8032 implementation). Keys come only from `trust/<environment>.json`
  in this Action release; test keys are never trusted.
- No redirects are followed; only HTTPS; pre-signed URLs must point to the pinned artifact hosts.
- When the Distribution API is unavailable the run fails (exit `25`): there is no cached or unverified
  fallback.
- The engine runs with `GITTODOCS_OFFLINE_ONLY=true` and without the API key or any State API setting in
  its environment. The repository is fingerprinted before and after the run and must be unchanged.
- **Forks:** `pull_request` runs from forks receive no secrets; the Action then skips (`skipped=true`).
  Avoid `pull_request_target` with this Action.

## Contract parity (`engine-distribution.api.v0`)

The Action follows the client rules of the contract (`x-gittodocs-wrapper-policy`, gittodocs-contracts
`1fadc01`, pinned in `tests/fixtures/engine-distribution/v0/SOURCE`) with no local deviation:

- **D-A1:** a key whose environment segment the selected deployment never accepts (`dev` accepts only
  `gtd_dev_`, `prod` only `gtd_live_`; synthetic `gtd_test_` keys are accepted by none) is refused locally
  (exit `21`) without sending it (scenario 29). A key that passes this check is still authenticated and
  authorized by the server (scenario 29b).
- **D-A2:** no cached-engine fallback when the Distribution API is unavailable (exit `25`, scenarios 13b/13c).
- Scenarios 26, 27 and 31 (other products) do not apply: this Action only requests `gittodocs-engine` (M1).

## Development

```bash
python3 -m unittest discover -s tests -t tests
# Optional end-to-end with the real engine in Linux containers (TEST release, no network):
GITTODOCS_E2E_RELEASE_DIR=/path/to/test-release python3 -m unittest discover -s tests -t tests
```

`tests/fixtures/engine-distribution/v0` is a verified copy of the contract scenarios
(`gittodocs-contracts`, see `SOURCE` and `SHA256SUMS`).
