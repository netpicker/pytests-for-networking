import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_217339_authenticate_ntp_sources_using_authentication',
    platform=['juniper_junos'],
)
def rule_v_217339_authenticate_ntp_sources_using_authentication(configuration):
    """V-217339 (JUNI-ND-001140, CAT II): The Juniper router must be configured to authenticate NTP sources using
    authentication that is cryptographically based.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217339_authenticate_ntp_sources_using_authentication.ref

    Every NTP server needs a `key` that is defined as `authentication-key` (with a type in `ALGORITHMS`) and listed
    in `trusted-key`. Skips when no NTP server is configured (V-217334 checks that).
    """
    ALGORITHMS = ('md5', 'sha1', 'sha256')  # md5 is in the STIG's example: remove it to require SHA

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
    ntp = node('system', 'ntp')
    if not ntp.get('server'):
        pytest.skip('no NTP servers configured: not applicable')
    keys = ntp.get('authentication-key', {})
    trusted = set(ntp.get('trusted-key', {}))
    failures = []
    for server, settings in ntp['server'].items():
        key = value(settings, 'key')
        if key is None:
            failures.append(f'NTP server {server} has no authentication key')
        elif key not in keys:
            failures.append(f'NTP server {server} uses key {key}, which is not an authentication-key')
        elif value(keys[key], 'type') not in ALGORITHMS:
            failures.append(f"NTP authentication-key {key} has type {value(keys[key], 'type')}")
        elif key not in trusted:
            failures.append(f'NTP server {server} uses key {key}, which is not a trusted-key')
    assert not failures, '; '.join(failures)
