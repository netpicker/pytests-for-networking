import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_229027_detect_the_addition_of_components_and_issue',
    platform=['juniper_junos'],
)
def rule_v_229027_detect_the_addition_of_components_and_issue(configuration):
    """V-229027 (JUSX-DM-000099, CAT III): The Juniper SRX Services Gateway must detect the addition of components and
    issue a priority 1 alert to the ISSM and SA, at a minimum.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_229027_detect_the_addition_of_components_and_issue.ref

    Passes when an SNMPv3 `notify` sends traps and a `notify-filter` includes the chassis traps (`CHASSIS_OIDS`), as in
    the STIG's fix. Sites that alert on component changes through syslog or a console method fail: check those by hand.
    """
    CHASSIS_OIDS = ('jnxChassisTraps', '.1', '1', '.1.3.6.1.4.1.2636.4.1', '1.3.6.1.4.1.2636.4.1')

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
    v3 = node('snmp', 'v3')
    assert v3.get('notify'), 'no SNMPv3 notify: component changes are not sent as traps'
    filters = [name for name, oids in v3.get('notify-filter', {}).items()
               if any('include' in oids.get('oid', {}).get(oid, {}) for oid in CHASSIS_OIDS)]
    assert filters, 'no SNMPv3 notify-filter includes jnxChassisTraps: component changes are not sent as traps'
