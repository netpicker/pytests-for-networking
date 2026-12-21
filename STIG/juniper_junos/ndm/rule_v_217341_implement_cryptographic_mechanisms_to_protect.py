import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_217341_implement_cryptographic_mechanisms_to_protect',
    platform=['juniper_junos'],
)
def rule_v_217341_implement_cryptographic_mechanisms_to_protect(configuration):
    """V-217341 (JUNI-ND-001200, CAT I): The Juniper router must be configured to implement cryptographic mechanisms
    to protect the confidentiality of remote maintenance sessions.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217341_implement_cryptographic_mechanisms_to_protect.ref

    Passes when SSH `ciphers` lists only `FIPS_CIPHERS`. Without `ciphers` the Junos default list includes ciphers
    that are not FIPS-approved (chacha20-poly1305). Skips when SSH is not enabled.
    """
    FIPS_CIPHERS = ('aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc',
                    'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com')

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
    ciphers = list(services['ssh'].get('ciphers', {}))
    assert ciphers, 'ssh ciphers is not set: the Junos default includes ciphers that are not FIPS-approved'
    weak = [cipher for cipher in ciphers if cipher not in FIPS_CIPHERS]
    assert not weak, f"ssh ciphers {' '.join(weak)} not FIPS-approved"
