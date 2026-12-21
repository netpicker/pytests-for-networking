import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_253911_use_fips_140_2_140_3_validated_algorithms',
    platform=['juniper_junos'],
)
def rule_v_253911_use_fips_140_2_140_3_validated_algorithms(configuration):
    """V-253911 (JUEX-NM-000340, CAT I): The Juniper EX switch must be configured to use FIPS 140-2/140-3-validated
    algorithms for authentication to a cryptographic module.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253911_use_fips_140_2_140_3_validated_algorithms.ref

    Fails when the password `format` is `md5` or `des`, and, when SSH is enabled, unless `ciphers`, `macs` and
    `key-exchange` are set and list only FIPS-validated algorithms (the Junos defaults include others). The random
    number generator (`system rng`) is not checked.
    """
    FIPS_CIPHERS = ('aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc',
                    'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com')
    FIPS_MACS = ('hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha2-256-etm@openssh.com',
                 'hmac-sha2-512-etm@openssh.com')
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
    failures = []
    password_format = value(node('system', 'login', 'password'), 'format', 'sha512')
    if password_format in ('md5', 'des'):
        failures.append(f'password format is {password_format}')
    ssh = node('system', 'services', 'ssh')
    if 'ssh' in node('system', 'services'):
        for setting, allowed in (('ciphers', FIPS_CIPHERS), ('macs', FIPS_MACS), ('key-exchange', FIPS_KEY_EXCHANGE)):
            configured = list(ssh.get(setting, {}))
            if not configured:
                failures.append(f'ssh {setting} is not set: the Junos default includes algorithms that are not FIPS')
            elif any(algorithm not in allowed for algorithm in configured):
                failures.append(f"ssh {setting} {' '.join(a for a in configured if a not in allowed)} not FIPS")
    assert not failures, '; '.join(failures)
