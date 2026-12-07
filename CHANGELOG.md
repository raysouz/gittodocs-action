# Changelog

## Unreleased (prepared for v1.0.0 — not published)

- DIST-04 contract parity: fixtures and pinned schemas re-synced from gittodocs-contracts `1fadc01`
  (scenario 13b now fails with exit 25, 29 selects `prod` and is refused locally, new 29b keeps the
  server answer). The recorded deviations D-A1/D-A2 are now contract policy and no longer exceptions in
  the tests. The `dev` environment no longer accepts synthetic `gtd_test_` keys (rejected by every
  deployment); the unavailability error states that a cached engine never replaces an authorization.

- Composite Action for the M1 Architecture Engine: authorized download (engine-distribution v0),
  Ed25519 manifest verification with pinned keys (OpenSSL 3 and RFC 8032, both must accept), size and
  SHA-256, safe archive extraction and ELF platform check, offline analysis, artifact upload.
- `environment` input (`dev`/`prod`, default `prod`, no fallback); keys of another environment are
  refused before any request (D-A1). No cached fallback when the API is unavailable (D-A2).
- Endpoints and operational trust stores are empty: every run fails closed (exit 25) until the v1
  release pins reviewed values (see RELEASING.md).
