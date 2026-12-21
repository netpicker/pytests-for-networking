import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253919_generate_an_immediate_real_time_alert_of_all_audit',
    platform=['juniper_junos'],
)
def rule_v_253919_generate_an_immediate_real_time_alert_of_all_audit(configuration):
    """V-253919 (JUEX-NM-000420, CAT II): The Juniper EX switch must be configured to generate an immediate real-time
    alert of all audit failure events requiring real-time alerts.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253919_generate_an_immediate_real_time_alert_of_all_audit.ref

    Passes when `chassis disk-partition /var` has `level high` and `level full` free-space thresholds (high at least the
    full one), or `snmp health-monitor` is configured with a `falling-threshold` below the `rising-threshold`. Whether
    the thresholds fit the environment is not checked.
    """
    def junos(text):
        """The Junos configuration (`show configuration`, brace format) as a tree of dicts, one level per word.

        `host 10.0.0.1 { any info; }` under `system syslog` is tree['system']['syslog']['host']['10.0.0.1'],
        which is {'any': {'info': {}}}; a list `[ a b ]` gives one key per member. Inactive statements are left
        out. Groups named by apply-groups are merged in after the statements configured locally, so a local value
        comes first.
        """
        tokens = re.findall(r'"(?:\\.|[^"\\])*"|/\*.*?\*/|#[^\n]*|[{};\[\]]|[^\s{};\[\]"]+', text, re.S)
        tree = {}
        stack, words, members = [tree], [], None
        for token in tokens:
            if token[0] == '#' or token.startswith('/*') or token == ']':
                continue
            if token == '[':
                members = []
            elif token in (';', '{'):
                here = stack[-1]
                if here is not None and words and words[0] != 'inactive:':
                    for word in words:
                        if word != 'protect:':
                            here = here.setdefault(word, {})
                    for member in members or []:
                        here.setdefault(member, {})
                else:
                    here = None
                if token == '{':
                    stack.append(here)
                words, members = [], None
            elif token == '}':
                if len(stack) > 1:
                    stack.pop()
            else:
                word = token[1:-1] if token[0] == '"' else token
                (words if members is None else members).append(word)

        def merge(here, group):
            for key, child in group.items():
                if not key.startswith('<') and key not in ('apply-groups', 'apply-groups-except'):
                    merge(here.setdefault(key, {}), child)

        def inherit(here, path):
            for name in here.get('apply-groups', {}):
                group = tree.get('groups', {}).get(name, {})
                for key in path:
                    group = group.get(key, {})
                merge(here, group)
            for key, child in here.items():
                if path or key != 'groups':
                    inherit(child, path + [key])

        inherit(tree, [])
        return tree

    tree = junos(str(configuration or ''))

    def node(*path):
        """The configuration under a path of words, or {} when the configuration doesn't have it."""
        here = tree
        for key in path:
            here = here.get(key, {})
        return here

    def required(*path):
        """The configuration under a path; skips the rule when the backup doesn't have it."""
        found = node(*path)
        if not found:
            pytest.skip(f"no '{' '.join(path)}' in the configuration: back up the device first")
        return found

    def value(here, key, default=None):
        """The value of `key <value>;` (the local one when a group sets it too), or the Junos default."""
        return next(iter(here.get(key, {})), default)

    required('system')
    failures = []
    levels = node('chassis', 'disk-partition', '/var', 'level')
    high_free = value(levels.get('high', {}), 'free-space')
    full_free = value(levels.get('full', {}), 'free-space')
    disk_alerts = high_free is not None and full_free is not None
    if disk_alerts and int(high_free) < int(full_free):
        failures.append(f'disk-partition /var level high free-space {high_free} is below level full ({full_free})')
    health = node('snmp', 'health-monitor')
    health_alerts = 'health-monitor' in node('snmp')
    rising, falling = value(health, 'rising-threshold', 80), value(health, 'falling-threshold', 70)
    if health_alerts and int(falling) >= int(rising):
        failures.append(f'snmp health-monitor falling-threshold {falling} is not below rising-threshold {rising}')
    assert disk_alerts or health_alerts, \
        'no audit storage alerts: configure chassis disk-partition /var levels high and full, or snmp health-monitor'
    assert not failures, '; '.join(failures)
