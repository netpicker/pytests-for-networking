import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_253929_implement_cryptographic_mechanisms_using_a_fips',
    platform=['juniper_junos'],
)
def rule_v_253929_implement_cryptographic_mechanisms_using_a_fips(configuration):
    """V-253929 (JUEX-NM-000520, CAT I): The Juniper EX switch must be configured to implement cryptographic mechanisms
    using a FIPS 140-2/140-3 approved algorithm to protect the confidentiality of remote maintenance sessions.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253929_implement_cryptographic_mechanisms_using_a_fips.ref

    Passes when SSH allows only protocol version 2 and `ciphers` and `key-exchange` list only FIPS-approved algorithms.
    Without them the Junos defaults include others (chacha20-poly1305, curve25519). Skips when SSH is not enabled. SNMP
    is checked by V-253925 and V-253928.
    """
    FIPS_CIPHERS = ('aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc',
                    'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com')
    FIPS_KEY_EXCHANGE = ('ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521')  # the STIG's list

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
    services = node('system', 'services')
    if 'ssh' not in services:
        pytest.skip('SSH is not enabled: not applicable')
    ssh = services['ssh']
    failures = []
    versions = set(ssh.get('protocol-version', {})) or {'v2'}
    if versions != {'v2'}:
        failures.append(f"ssh protocol-version is {' '.join(sorted(versions))}, only v2 allowed")
    for setting, allowed in (('ciphers', FIPS_CIPHERS), ('key-exchange', FIPS_KEY_EXCHANGE)):
        configured = list(ssh.get(setting, {}))
        if not configured:
            failures.append(f'ssh {setting} is not set: the Junos default includes algorithms that are not FIPS')
        elif any(algorithm not in allowed for algorithm in configured):
            failures.append(f"ssh {setting} {' '.join(a for a in configured if a not in allowed)} not FIPS-approved")
    assert not failures, '; '.join(failures)
