#!/usr/bin/env python3
"""Compare two local --security-report snapshots without reading raw configurations."""
import argparse
import json
from pathlib import Path
import re
import sys


def digest(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('invalid digest')
    return value


def systems(report):
    if (report['schemaVersion'] != 1 or report['configurationValid'] is not True
            or not isinstance(report['systems'], list) or not report['systems']
            or type(report['baselineSatisfied']) is not bool):
        raise ValueError('invalid deployment report')
    result = {}
    for entry in report['systems']:
        name = entry['scope']
        if not isinstance(name, str) or not name or name in result:
            raise ValueError('missing or ambiguous system')
        controls = entry['controls']
        snapshot = controls['policySnapshot']
        if snapshot['version'] != 1 or not isinstance(snapshot['rules'], list):
            raise ValueError('unsupported snapshot')
        rules = {}
        for rule in snapshot['rules']:
            key = rule['source'], rule['index']
            if (key[0] not in ('static', 'dynamic', 'delegation') or type(key[1]) is not int
                    or key[1] < 0 or key in rules):
                raise ValueError('invalid rule position')
            item = {'sha256': digest(rule['sha256'])}
            if key[0] != 'delegation':
                if (rule['effect'] not in ('allow', 'deny') or type(rule['enabled']) is not bool
                        or type(rule['priority']) is not int):
                    raise ValueError('invalid rule metadata')
                item.update(effect=rule['effect'], enabled=rule['enabled'], priority=rule['priority'])
            rules[key] = item
        result[name] = (digest(snapshot['sha256']), rules, entry)
    return result


def compare(before, after):
    old, new = systems(before), systems(after)
    changes = []
    for name in sorted(old.keys() | new.keys()):
        if name not in old or name not in new:
            changes.append({'scope': name, 'change': 'added' if name in new else 'removed',
                            'sha256': (new if name in new else old)[name][0]})
            continue
        old_hash, left, a = old[name]
        new_hash, right, b = new[name]
        positions = [{'source': key[0], 'index': key[1], 'before': left.get(key), 'after': right.get(key)}
                     for key in sorted(left.keys() | right.keys()) if left.get(key) != right.get(key)]
        if old_hash == new_hash and positions:
            raise ValueError('inconsistent snapshot')
        fields = [key for key in ('strictJwt', 'content', 'checks') if a[key] != b[key]]
        for key in sorted(a['controls'].keys() | b['controls'].keys()):
            if key != 'policySnapshot' and a['controls'].get(key) != b['controls'].get(key):
                fields.append('controls.' + key)
        if old_hash != new_hash or fields:
            changes.append({'scope': name, 'change': 'modified', 'before': old_hash, 'after': new_hash,
                            'rulePositions': positions, 'changedFields': fields})
    return {'schemaVersion': 1, 'changes': changes,
            'configChanged': digest(before['configSha256']) != digest(after['configSha256']),
            'binaryChanged': digest(before['binarySha256']) != digest(after['binarySha256']),
            'baselineBefore': before['baselineSatisfied'], 'baselineAfter': after['baselineSatisfied']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    args = parser.parse_args()
    try:
        result = compare(json.loads(args.before.read_text()), json.loads(args.after.read_text()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print('Expected two valid security reports with unique system names and policy snapshots.', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
