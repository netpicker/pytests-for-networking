import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_253910_only_store_cryptographic_representations',
    platform=['juniper_junos'],
)
def rule_v_253910_only_store_cryptographic_representations(configuration):
    """V-253910 (JUEX-NM-000330, CAT I): The Juniper EX switch must be configured to only store cryptographic
    representations of passwords.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253910_only_store_cryptographic_representations.ref

    Fails when the password `format` is `md5` or `des` (Junos default: SHA-2), and on root and user passwords stored as
    an MD5 (`$1$`) or DES crypt hash.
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
    password_format = value(node('system', 'login', 'password'), 'format', 'sha512')
    if password_format in ('md5', 'des'):
        failures.append(f'password format is {password_format}')
    accounts = {'root': node('system', 'root-authentication')}
    accounts.update({f'user {name}': user.get('authentication', {})
                     for name, user in node('system', 'login', 'user').items()})
    for account, authentication in accounts.items():
        hashed = value(authentication, 'encrypted-password')
        if hashed and (hashed.startswith('$1$') or not hashed.startswith('$')):
            failures.append(f'{account} password is an MD5 or DES hash')
    assert not failures, '; '.join(failures)
