import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_223224_use_and_securely_configure_snmpv3_with_sha256',
    platform=['juniper_junos'],
)
def rule_v_223224_use_and_securely_configure_snmpv3_with_sha256(configuration):
    """V-223224 (JUSX-DM-000146, CAT I): For nonlocal maintenance sessions using SNMP, the Juniper SRX Services Gateway
    must use and securely configure SNMPv3 with SHA256 or higher to protect the integrity of maintenance and diagnostic
    communications.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223224_use_and_securely_configure_snmpv3_with_sha256.ref

    Passes when SNMP has SNMPv3 users and each has `authentication-sha256` or stronger (`STRONG_AUTHENTICATION`). Skips
    when there is no `snmp` section.
    """
    STRONG_AUTHENTICATION = ('authentication-sha256', 'authentication-sha384', 'authentication-sha512')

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

    required('system')
    if 'snmp' not in tree:
        pytest.skip('no snmp section: SNMP is not used')
    users = snmp_users()
    assert users, 'SNMP is configured without SNMPv3 users'
    weak = [name for name, user in users.items() if not any(algorithm in user for algorithm in STRONG_AUTHENTICATION)]
    assert not weak, f"SNMPv3 user {', '.join(weak)} has no SHA-256 or stronger authentication"
