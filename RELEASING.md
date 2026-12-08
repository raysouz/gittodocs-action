# Releasing gittodocs-action (DIST-04-F) — prepared, not executed

The public `v1` tag is a human gate. Nothing below has been executed.

## Preconditions (each with recorded evidence in engineering-control-plane)

1. DEV Distribution API deployed and smoke-tested; its HTTPS origin and the exact artifact host(s) known.
2. DEV release signing key generated in KMS; its public key reviewed (key id `gtd-release-NNNN-NN`).
3. A real M1 release published to the private DEV store, signed by that key.
4. A real DEV API key issued for homologation (never committed, stored only as a GitHub secret).
5. K-14-1: `python3 -I governance/verify_protection.py verify` exits 0 over a read-only snapshot taken after the
   authorized activation of the rulesets and settings in `governance/README.md` (tags `v*` protected).
6. Production stays closed (ADR-0030 D-2): `prod.endpoint` and `trust/prod.json` remain empty for v1.0.0
   unless a separate production decision says otherwise.

## Steps

1. Reviewed PR that sets `config/environments.json` `dev.endpoint` / `dev.artifact_hosts` and adds the
   reviewed public key to `trust/dev.json` (test keys are rejected by the test suite).
2. CI green on `ubuntu-24.04` and `ubuntu-24.04-arm`.
3. External homologation (DIST-04-VAL): at least three repositories in at least two accounts or
   organizations, on linux-amd64 and linux-arm64, with `environment: dev` and the real DEV key; record run
   ids and artifacts.
4. Human approval, then an annotated immutable tag `v1.0.0` on the merge commit and the moving major tag
   `v1` (advanced only between compatible releases, ADR-ENG-0013).
5. GitHub release notes listing the pinned endpoint, key ids, contract version and known limitations.
