"""CLOSEOUT-03 (K-14-1): the proposed protection of the public Action and its read-only verifier.

Offline and synthetic: no request reaches GitHub. Passing these tests proves the proposal and the verifier,
never that the protection is active; only `verify_protection.py verify` over a real read-only snapshot taken
after the authorized activation does.
"""
import copy
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'governance'))
import verify_protection as vp  # noqa: E402

CI = (ROOT / '.github' / 'workflows' / 'ci.yml').read_text(encoding='utf-8')
GITHUB_ACTIONS_APP_ID = 15368  # App id of GitHub Actions (check runs of this repository), not a bot account id


def snapshot(tmp, rulesets, **settings):
    base = {
        'repository': {'security_and_analysis': {'secret_scanning_push_protection': {'status': 'enabled'}}},
        'immutable_releases': {'enabled': True, 'enforced_by_owner': False},
        'actions_permissions': {'enabled': True, 'allowed_actions': 'selected', 'sha_pinning_required': True},
        'workflow_permissions': {'default_workflow_permissions': 'read', 'can_approve_pull_request_reviews': False},
        'fork_pr_approval': {'approval_policy': 'all_external_contributors'},
        'codeowners_errors': {'errors': []},
        'rulesets': [{'id': i + 1, 'name': r['name']} for i, r in enumerate(rulesets)],
    }
    base.update(settings)
    d = Path(tmp)
    for key, value in base.items():
        (d / f'{key}.json').write_text(json.dumps(value), encoding='utf-8')
        (d / f'{key}.status').write_text('0', encoding='utf-8')
    (d / 'rulesets_detail.json').write_text(json.dumps(rulesets), encoding='utf-8')
    return d


def desired_list():
    return [copy.deepcopy(v) for v in vp.load_desired().values()]


class Proposal(unittest.TestCase):
    def test_static_invariants_hold(self):
        self.assertEqual(vp.static_findings(), [])

    def test_required_checks_are_the_ci_jobs_of_both_architectures(self):
        main = vp.load_desired()['gittodocs-main-protection']
        rule = next(r for r in main['rules'] if r['type'] == 'required_status_checks')
        contexts = {c['context'] for c in rule['parameters']['required_status_checks']}
        jobs = set(re.findall(r'^  ([a-z][a-z-]*):\n', CI.split('\njobs:\n', 1)[1], re.M))
        runners = re.findall(r'runner: \[([^\]]+)\]', CI)
        expected = {f'{j} ({r.strip()})' for j in jobs for r in runners[0].split(',')}
        self.assertEqual(contexts, expected)
        # Bound to the GitHub Actions App id, so another integration cannot satisfy them.
        self.assertTrue(all(c['integration_id'] == GITHUB_ACTIONS_APP_ID
                            for c in rule['parameters']['required_status_checks']))

    def test_release_tags_cannot_be_moved_or_deleted_by_anyone(self):
        d = vp.load_desired()
        semver, nodel = d['gittodocs-tags-semver-immutable'], d['gittodocs-tags-no-deletion']
        self.assertEqual(semver['bypass_actors'], [])
        self.assertEqual(nodel['bypass_actors'], [])
        self.assertEqual(semver['conditions']['ref_name']['include'], ['refs/tags/v*.*.*'])
        self.assertEqual(nodel['conditions']['ref_name']['include'], ['refs/tags/v*'])

    def test_only_admins_create_tags_or_move_the_major_tag(self):
        admin = vp.load_desired()['gittodocs-tags-admin-only']
        self.assertEqual(admin['bypass_actors'], [vp.ADMIN_ROLE])
        self.assertEqual({r['type'] for r in admin['rules']}, {'creation', 'update'})

    def test_solo_profile_does_not_pretend_to_be_an_independent_review(self):
        # K-14-4: with one maintainer an approval count of 1 blocks every merge or forces a bypass; the proposal
        # keeps 0 and records the two-person overlay for when a second maintainer exists.
        pr = next(r for r in vp.load_desired()['gittodocs-main-protection']['rules'] if r['type'] == 'pull_request')
        self.assertEqual(pr['parameters']['required_approving_review_count'], 0)
        overlay = json.loads((ROOT / 'governance' / 'rulesets' / 'main-branch.two-person.overlay.json').read_text())
        self.assertEqual(overlay['pull_request']['required_approving_review_count'], 1)
        self.assertTrue(overlay['pull_request']['require_last_push_approval'])

    def test_codeowners_covers_the_distribution_surface(self):
        owners = (ROOT / '.github' / 'CODEOWNERS').read_text(encoding='utf-8')
        for pattern in ('*', '/.github/', '/action.yml', '/config/', '/trust/', '/governance/'):
            self.assertRegex(owners, rf'(?m)^{re.escape(pattern)}\s+@\w')


class Verifier(unittest.TestCase):
    def run_verify(self, rulesets, **settings):
        with tempfile.TemporaryDirectory() as tmp:
            return vp.verify(snapshot(tmp, rulesets, **settings))

    def states(self, out):
        return {r['item']: r['state'] for r in out['results']}

    def test_desired_configuration_is_enforced(self):
        out = self.run_verify(desired_list())
        self.assertEqual(out['status'], 'enforced', out)

    def test_current_state_2026_12_08_is_not_enforced(self):
        # Read-only collection: rulesets [], immutable releases off, sha pinning off, first-time contributors only.
        out = self.run_verify([], immutable_releases={'enabled': False, 'enforced_by_owner': False},
                              actions_permissions={'enabled': True, 'allowed_actions': 'all',
                                                   'sha_pinning_required': False},
                              fork_pr_approval={'approval_policy': 'first_time_contributors'},
                              repository={'security_and_analysis': {
                                  'secret_scanning_push_protection': {'status': 'disabled'}}})
        self.assertEqual(out['status'], 'not-enforced')
        self.assertEqual(out['open'], 8)

    def test_evaluate_mode_is_not_enforcement(self):
        rs = desired_list()
        rs[0]['enforcement'] = 'evaluate'
        self.assertEqual(self.states(self.run_verify(rs))[rs[0]['name']], 'weaker')

    def test_bypass_actor_added_to_an_immutable_ruleset_is_detected(self):
        rs = desired_list()
        semver = next(r for r in rs if r['name'] == 'gittodocs-tags-semver-immutable')
        semver['bypass_actors'] = [vp.ADMIN_ROLE]
        self.assertEqual(self.states(self.run_verify(rs))['gittodocs-tags-semver-immutable'], 'weaker')

    def test_dropped_update_rule_is_detected(self):
        rs = desired_list()
        semver = next(r for r in rs if r['name'] == 'gittodocs-tags-semver-immutable')
        semver['rules'] = [r for r in semver['rules'] if r['type'] != 'update']
        self.assertEqual(self.states(self.run_verify(rs))['gittodocs-tags-semver-immutable'], 'weaker')

    def test_narrowed_tag_pattern_is_detected(self):
        rs = desired_list()
        nodel = next(r for r in rs if r['name'] == 'gittodocs-tags-no-deletion')
        nodel['conditions']['ref_name']['include'] = ['refs/tags/v1']
        self.assertEqual(self.states(self.run_verify(rs))['gittodocs-tags-no-deletion'], 'weaker')

    def test_required_check_from_any_integration_is_weaker(self):
        rs = desired_list()
        main = next(r for r in rs if r['name'] == 'gittodocs-main-protection')
        rule = next(r for r in main['rules'] if r['type'] == 'required_status_checks')
        for c in rule['parameters']['required_status_checks']:
            c.pop('integration_id')
        self.assertEqual(self.states(self.run_verify(rs))['gittodocs-main-protection'], 'weaker')

    def test_failed_read_is_never_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = snapshot(tmp, desired_list())
            (d / 'immutable_releases.status').write_text('1', encoding='utf-8')
            out = vp.verify(d)
        self.assertEqual(self.states(out)['immutable_releases.enabled'], 'missing')

    def test_collector_only_issues_get_requests(self):
        seen = []

        def runner(argv):
            seen.append(argv)

            class R:
                returncode, stdout = 0, '[]'
            return R()

        with tempfile.TemporaryDirectory() as tmp:
            vp.collect(tmp, runner=runner)
        self.assertTrue(seen)
        self.assertTrue(all(a[:4] == ['gh', 'api', '-X', 'GET'] and len(a) == 5 for a in seen), seen)


if __name__ == '__main__':
    unittest.main()
