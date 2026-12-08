#!/usr/bin/env python3
"""Read-only verification of the K-14-1 protection of the public Action (CLOSEOUT-03).

It compares the effective GitHub configuration with the desired rulesets in governance/rulesets/ and the
repository settings below. It never changes anything:

  verify_protection.py plan                      print the exact read-only `gh api -X GET` commands
  verify_protection.py collect --out DIR         run only those GET requests and store the raw answers
  verify_protection.py verify --snapshot DIR     offline comparison; exit 0 enforced, 3 not enforced

A ruleset file in this repository proves nothing: only an active remote ruleset with the same rules, the same
patterns and no extra bypass actor counts. The desired files are the proposal reviewed by a human before the
authorized activation (governance/README.md).
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
RULESETS = HERE / 'rulesets'
OWNER, REPO = 'raysouz', 'gittodocs-action'
# name -> endpoint, all GET and none returning secret values.
ENDPOINTS = {
    'repository': 'repos/{o}/{r}',
    'rulesets': 'repos/{o}/{r}/rulesets?includes_parents=true',
    'immutable_releases': 'repos/{o}/{r}/immutable-releases',
    'actions_permissions': 'repos/{o}/{r}/actions/permissions',
    'workflow_permissions': 'repos/{o}/{r}/actions/permissions/workflow',
    'fork_pr_approval': 'repos/{o}/{r}/actions/permissions/fork-pr-contributor-approval',
    'codeowners_errors': 'repos/{o}/{r}/codeowners/errors',
}
DESIRED_FILES = ('main-branch.json', 'tags-no-deletion.json', 'tags-semver-immutable.json', 'tags-admin-only.json')
ADMIN_ROLE = {'actor_id': 5, 'actor_type': 'RepositoryRole', 'bypass_mode': 'always'}
DESIRED_SETTINGS = {
    'immutable_releases.enabled': True,
    'actions_permissions.sha_pinning_required': True,
    'workflow_permissions.default_workflow_permissions': 'read',
    'workflow_permissions.can_approve_pull_request_reviews': False,
    'fork_pr_approval.approval_policy': 'all_external_contributors',
    'repository.security_and_analysis.secret_scanning_push_protection.status': 'enabled',
}


class ProtectionError(Exception):
    """Malformed desired configuration or snapshot; the verification fails closed."""


def load_desired(directory=RULESETS):
    desired = {}
    for name in DESIRED_FILES:
        doc = json.loads((Path(directory) / name).read_text(encoding='utf-8'))
        if doc.get('enforcement') != 'active' or not doc.get('name') or not doc.get('rules'):
            raise ProtectionError(f'{name}: a desired ruleset must be named, active and carry rules')
        desired[doc['name']] = doc
    return desired


def commands(owner=OWNER, repo=REPO):
    return {k: ['gh', 'api', '-X', 'GET', v.format(o=owner, r=repo)] for k, v in ENDPOINTS.items()}


def collect(out, runner=None):
    """One GET per endpoint, plus one GET per ruleset id for its rules. Failures are stored, never retried."""
    runner = runner or (lambda argv: subprocess.run(argv, capture_output=True, text=True, check=False))
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for key, argv in commands().items():
        assert argv[2:4] == ['-X', 'GET']
        res = runner(argv)
        (out / f'{key}.json').write_text(res.stdout or '', encoding='utf-8')
        (out / f'{key}.status').write_text(str(res.returncode), encoding='utf-8')
    listed = _json(out, 'rulesets') or []
    details = []
    for item in listed:
        if not isinstance(item, dict) or not re.fullmatch(r'[0-9]{1,12}', str(item.get('id', ''))):
            continue
        res = runner(['gh', 'api', '-X', 'GET', f'repos/{OWNER}/{REPO}/rulesets/{item["id"]}'])
        if res.returncode == 0 and res.stdout:
            details.append(json.loads(res.stdout))
    (out / 'rulesets_detail.json').write_text(json.dumps(details, indent=2, sort_keys=True), encoding='utf-8')
    return out


def _json(directory, key):
    path = Path(directory) / f'{key}.json'
    if not path.exists():
        return None
    status = Path(directory) / f'{key}.status'
    if status.exists() and status.read_text(encoding='utf-8').strip() != '0':
        return None
    text = path.read_text(encoding='utf-8').strip()
    return json.loads(text) if text else None


def _get(doc, dotted):
    node = doc
    for part in dotted.split('.'):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _rules(doc):
    return sorted((json.dumps(r, sort_keys=True) for r in doc.get('rules') or []))


def _bypass(doc):
    return sorted(json.dumps({k: a.get(k) for k in ('actor_id', 'actor_type', 'bypass_mode')}, sort_keys=True)
                  for a in doc.get('bypass_actors') or [])


def verify(snapshot, desired=None):
    """Per desired item: enforced | missing | weaker. Any item not enforced keeps the whole result open."""
    desired = desired or load_desired()
    remote = {d.get('name'): d for d in (_json_list(snapshot, 'rulesets_detail'))}
    results = []
    for name, want in sorted(desired.items()):
        have = remote.get(name)
        if have is None:
            results.append({'item': name, 'state': 'missing', 'detail': 'ruleset absent'})
            continue
        problems = []
        if have.get('enforcement') != 'active':
            problems.append(f'enforcement={have.get("enforcement")!r}')
        if have.get('target') != want['target']:
            problems.append(f'target={have.get("target")!r}')
        if (have.get('conditions') or {}).get('ref_name') != want['conditions']['ref_name']:
            problems.append('ref patterns differ')
        missing_rules = sorted(set(_rules(want)) - set(_rules(have)))
        if missing_rules:
            problems.append(f'rules missing or weaker: {missing_rules}')
        extra_bypass = sorted(set(_bypass(have)) - set(_bypass(want)))
        if extra_bypass:
            problems.append(f'extra bypass actors: {extra_bypass}')
        results.append({'item': name, 'state': 'weaker' if problems else 'enforced',
                        'detail': '; '.join(problems) or 'active with the desired rules'})
    docs = {k: _json(snapshot, k) for k in ENDPOINTS}
    for dotted, value in sorted(DESIRED_SETTINGS.items()):
        key, _, rest = dotted.partition('.')
        got = _get(docs.get(key), rest) if docs.get(key) is not None else None
        state = 'enforced' if got == value else ('missing' if got is None else 'weaker')
        results.append({'item': dotted, 'state': state, 'detail': f'expected {value!r}, got {got!r}'})
    open_items = [r for r in results if r['state'] != 'enforced']
    return {'status': 'enforced' if not open_items else 'not-enforced', 'open': len(open_items), 'results': results}


def _json_list(directory, key):
    path = Path(directory) / f'{key}.json'
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else []


def static_findings(desired=None):
    """Invariants of the proposal itself (they hold before any activation)."""
    desired = desired or load_desired()
    errors = []
    for name, doc in desired.items():
        types = {r['type'] for r in doc['rules']}
        if doc['target'] == 'tag' and name != 'gittodocs-tags-admin-only' and doc['bypass_actors']:
            errors.append(f'{name}: immutability rulesets must have no bypass actor')
        if doc['target'] == 'branch' and doc['bypass_actors']:
            errors.append(f'{name}: the default branch ruleset must have no bypass actor')
        if name == 'gittodocs-tags-admin-only' and doc['bypass_actors'] != [ADMIN_ROLE]:
            errors.append(f'{name}: only the repository admin role may create or move tags')
        if name == 'gittodocs-tags-semver-immutable' and not {'update', 'non_fast_forward'} <= types:
            errors.append(f'{name}: release tags must refuse update and force push')
        if name == 'gittodocs-tags-no-deletion' and 'deletion' not in types:
            errors.append(f'{name}: tags must refuse deletion')
    return errors


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('command', choices=('plan', 'collect', 'verify', 'static'))
    p.add_argument('--out')
    p.add_argument('--snapshot')
    a = p.parse_args(argv)
    if a.command == 'plan':
        for argv_ in commands().values():
            print(' '.join(argv_))
        return 0
    if a.command == 'static':
        errors = static_findings()
        print(json.dumps({'errors': errors}, indent=2))
        return 1 if errors else 0
    if a.command == 'collect':
        if not a.out:
            raise ProtectionError('collect needs --out')
        collect(a.out)
        return 0
    if not a.snapshot:
        raise ProtectionError('verify needs --snapshot')
    out = verify(a.snapshot)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out['status'] == 'enforced' else 3


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ProtectionError, json.JSONDecodeError) as exc:
        print(f'PROTECTION VERIFICATION BLOCKED: {exc}', file=sys.stderr)
        sys.exit(1)
