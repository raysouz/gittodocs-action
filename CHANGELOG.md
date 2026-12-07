# Changelog

## Unreleased (prepared for v1.0.0 — not published)

- Composite Action for the M1 Architecture Engine: authorized download (engine-distribution v0),
  Ed25519 manifest verification with pinned keys (OpenSSL 3 and RFC 8032, both must accept), size and
  SHA-256, safe archive extraction and ELF platform check, offline analysis, artifact upload.
- `environment` input (`dev`/`prod`, default `prod`, no fallback); keys of another environment are
  refused before any request (D-A1). No cached fallback when the API is unavailable (D-A2).
- Endpoints and operational trust stores are empty: every run fails closed (exit 25) until the v1
  release pins reviewed values (see RELEASING.md).
