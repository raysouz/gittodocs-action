# Protection of the public Action (K-14-1) — proposal, not active

Prepared by CLOSEOUT-03 on 2026-12-08. **Nothing here is active.** The files describe the desired GitHub
configuration; `verify_protection.py` proves, read-only, whether the remote state matches it. The public `v1`
(RELEASING.md) must not be created before `verify_protection.py verify` exits 0.

## 1. Desired configuration

| Item | File / setting | Why |
|---|---|---|
| Default branch | `rulesets/main-branch.json`: no deletion, no force push, linear history, PR required, conversations resolved, the 4 CI checks (`test` and `consumer-fail-closed` on `ubuntu-24.04` and `ubuntu-24.04-arm`) bound to the GitHub Actions App id `15368`, **no bypass actor** | consumers execute `main`-derived code; no direct push, no unreviewed change, no check produced by another integration |
| Release tags | `rulesets/tags-semver-immutable.json`: `refs/tags/v*.*.*` refuse update and force push, **no bypass** | PD-DIST04-01: `vX.Y.Z` is immutable for everyone, administrators included |
| All `v*` tags | `rulesets/tags-no-deletion.json`: deletion refused, **no bypass** | a deleted tag can be recreated on another commit |
| Tag creation / major tag | `rulesets/tags-admin-only.json`: creation and update of `v*` only for the repository admin role (`RepositoryRole` 5) | only the release owner creates tags and moves `v1` between compatible releases (ADR-ENG-0013) |
| Immutable releases | `PUT repos/raysouz/gittodocs-action/immutable-releases` | a published release and its tag cannot be altered |
| Actions | `sha_pinning_required: true` (the CI already pins `actions/checkout` by SHA) | no mutable third-party code in this repository's runs |
| Fork PRs | approval policy `all_external_contributors` (today `first_time_contributors`) | a returning outside contributor cannot run workflows without approval |
| Secret scanning push protection | enabled (today disabled; available to public repositories) | stops an API key from reaching a public commit |
| `GITHUB_TOKEN` | `read`, Actions cannot approve PRs | **already enforced** (RC-08) |

Two-person review: `rulesets/main-branch.two-person.overlay.json` (1 approval, code owner review, last-push
approval). Apply it only when a second maintainer with write access exists (K-14-4). With one maintainer it makes
every merge impossible without a bypass actor, and a bypass actor is forbidden on the default branch. The solo
profile is **not** an independent review and is not reported as one.

## 2. Activation (human, authorized; not executed)

Permissions: repository administrator of `raysouz/gittodocs-action` (rulesets, settings) using the owner's own
session. No token is created for this and no App is needed.

1. `python3 -I governance/verify_protection.py static` → `errors: []`.
2. Create the four rulesets in this order: `tags-no-deletion`, `tags-semver-immutable`, `tags-admin-only`,
   `main-branch` (`gh api -X POST repos/raysouz/gittodocs-action/rulesets --input governance/rulesets/<file>`).
   Remove the `_comment` key only from the overlay, which is never posted alone.
3. Settings: immutable releases, `sha_pinning_required`, fork approval policy and push protection.
4. `python3 -I governance/verify_protection.py collect --out <dir>` then `verify --snapshot <dir>` → exit 0.

## 3. Operational impact

- Every change to `main` goes through a PR with the 4 checks green; direct pushes and force pushes fail.
- Administrators are not exempt on `main` or on `vX.Y.Z`. A wrong `vX.Y.Z` is corrected with a new patch
  version, never by moving it.
- `v1` moves only by an administrator, only to a compatible release.

## 4. Recovery

- A ruleset that blocks legitimate work: set its `enforcement` to `disabled` (owner, audited in the ruleset
  history), fix, re-enable and re-run `verify`. Never delete a tag ruleset to work around it.
- A wrong immutable release cannot be edited: publish `vX.Y.Z+1` and document the faulty one.

## 5. Negative tests after activation (expected to fail, run by the owner on a scratch branch/tag)

| Attempt | Expected |
|---|---|
| `git push origin HEAD:main` | rejected (PR required) |
| `git push --force origin <old>:main` | rejected (non fast-forward) |
| `git push origin :refs/tags/v0.0.0-test` after creating it | rejected (deletion) |
| `git tag -f v0.0.1 <other> && git push -f origin v0.0.1` | rejected (update of `v*.*.*`) |
| PR with a failing `test (ubuntu-24.04-arm)` | not mergeable |
| status `test (ubuntu-24.04)` posted by another integration | not accepted (integration id) |

Record the rejected command output (no secrets) and the run ids in engineering-control-plane.

## 6. Evidence expected

`verify_protection.py verify` exit 0 over a snapshot taken after activation, the negative-test outputs above,
and the ruleset ids. A file in this directory, a passing unit test or this README are not evidence of
enforcement.
