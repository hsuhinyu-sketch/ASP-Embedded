import copy
import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/security_policy_diff.py'
SPEC = importlib.util.spec_from_file_location('security_policy_diff', SCRIPT)
diff = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(diff)


class PolicyDiff(unittest.TestCase):
    def setUp(self):
        rule = {'index': 0, 'source': 'static', 'effect': 'allow', 'enabled': True, 'priority': 0,
                'sha256': '1' * 64, 'extra': 'private-marker'}
        snapshot = {'version': 1, 'sha256': 'a' * 64, 'rules': [rule]}
        system = {'scope': 'alpha', 'controls': {'policySnapshot': snapshot},
                  'strictJwt': {'llm': True}, 'content': {}, 'checks': []}
        self.before = {'schemaVersion': 1, 'configurationValid': True, 'baselineSatisfied': True,
                       'systems': [system], 'configSha256': 'b' * 64, 'binarySha256': 'c' * 64}
        self.after = copy.deepcopy(self.before)
        self.system = self.after['systems'][0]

    def test_reordered_scopes_and_changed_entry_point(self):
        other = dict(copy.deepcopy(self.system), scope='beta')
        self.before['systems'].append(copy.deepcopy(other))
        self.after['systems'].insert(0, other)
        self.assertEqual(diff.compare(self.before, self.after)['changes'], [])
        self.system['strictJwt']['llm'] = False
        change, = diff.compare(self.before, self.after)['changes']
        self.assertEqual(change['changedFields'], ['strictJwt'])
        self.assertEqual(change['rulePositions'], [])

    def test_rename_reports_both_scopes(self):
        self.system['scope'] = 'beta'
        changes = diff.compare(self.before, self.after)['changes']
        self.assertEqual([(c['scope'], c['change']) for c in changes],
                         [('alpha', 'removed'), ('beta', 'added')])

    def test_decision_change_and_inconsistent_fingerprints(self):
        snapshot = self.system['controls']['policySnapshot']
        snapshot['rules'][0].update(effect='deny', sha256='2' * 64)
        with self.assertRaises(ValueError):
            diff.compare(self.before, self.after)
        snapshot['sha256'] = 'd' * 64
        change, = diff.compare(self.before, self.after)['changes']
        self.assertNotIn('private-marker', str(change))
        position, = change['rulePositions']
        self.assertEqual(position['before']['effect'], 'allow')
        self.assertEqual(position['after']['effect'], 'deny')
