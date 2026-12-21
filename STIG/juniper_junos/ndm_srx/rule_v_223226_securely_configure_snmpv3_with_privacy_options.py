import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_223226_securely_configure_snmpv3_with_privacy_options',
    platform=['juniper_junos'],
)
def rule_v_223226_securely_configure_snmpv3_with_privacy_options(configuration):
    """V-223226 (JUSX-DM-000149, CAT I): The Juniper SRX Services Gateway must securely configure SNMPv3 with privacy
    options to protect the confidentiality of nonlocal maintenance and diagnostic communications using SNMP.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223226_securely_configure_snmpv3_with_privacy_options.ref

    Fails on SNMPv1/v2c communities (not encrypted), on SNMPv3 users without `privacy-aes128` and on target parameters
    with a security level other than `privacy`. Skips when SNMP is not used.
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

    def snmp_users():
        """The SNMPv3 USM users, local and remote engine, by name."""
        users = dict(node('snmp', 'v3', 'usm', 'local-engine', 'user'))
        for engine in node('snmp', 'v3', 'usm', 'remote-engine').values():
            users.update(engine.get('user', {}))
        return users

    communities = list(node('snmp', 'community'))
    users = snmp_users()
    if not communities and not users:
        pytest.skip('SNMP is not used: no community or SNMPv3 user')
    failures = [f'SNMP community {name} is not encrypted' for name in communities]
    failures += [f'SNMPv3 user {name} has no privacy-aes128' for name, user in users.items()
                 if 'privacy-aes128' not in user]
    for name, parameters in node('snmp', 'v3', 'target-parameters').items():
        level = value(parameters.get('parameters', {}), 'security-level')
        if level != 'privacy':
            failures.append(f'SNMPv3 target-parameters {name} has security-level {level}, privacy required')
    assert not failures, '; '.join(failures)
