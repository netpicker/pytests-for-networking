import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_223203_protect_the_loopback_interface_with_firewall',
    platform=['juniper_junos'],
)
def rule_v_223203_protect_the_loopback_interface_with_firewall(configuration):
    """V-223203 (JUSX-DM-000084, CAT II): If the loopback interface is used, the Juniper SRX Services Gateway must
    protect the loopback interface with firewall filters for known attacks that may exploit this interface.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223203_protect_the_loopback_interface_with_firewall.ref

    Every family (`inet`, `inet6`) configured on lo0 unit 0 needs an input filter that is defined under `firewall`.
    Whether the filters protect against the known attacks is not checked. Skips when lo0 unit 0 is not configured (the
    loopback is not used).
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

    required('interfaces')
    families = node('interfaces', 'lo0', 'unit', '0', 'family')
    if not families:
        pytest.skip('lo0 unit 0 is not configured: not applicable')
    failures = []
    for family in ('inet', 'inet6'):
        if family not in families:
            continue
        applied = families[family].get('filter', {})
        names = [*applied.get('input', {}), *applied.get('input-list', {})]
        defined = node('firewall', 'family', family, 'filter')
        if family == 'inet':
            defined = {**node('firewall', 'filter'), **defined}
        if not names:
            failures.append(f'lo0 unit 0 family {family} has no input filter')
        failures += [f'lo0 family {family} input filter {name} is not defined under firewall'
                     for name in names if name not in defined]
    assert not failures, '; '.join(failures)
