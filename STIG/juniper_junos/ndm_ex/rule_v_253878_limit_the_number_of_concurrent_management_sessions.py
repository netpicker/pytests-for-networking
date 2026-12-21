import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253878_limit_the_number_of_concurrent_management_sessions',
    platform=['juniper_junos'],
)
def rule_v_253878_limit_the_number_of_concurrent_management_sessions(configuration):
    """V-253878 (JUEX-NM-000010, CAT II): The Juniper EX switch must be configured to limit the number of concurrent
    management sessions to 1 or an organization-defined value.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253878_limit_the_number_of_concurrent_management_sessions.ref

    Passes when SSH, and NETCONF over SSH when it is enabled, have a `connection-limit` of at most
    `CONNECTION_LIMIT_MAX`. Skips when neither is enabled.
    """
    CONNECTION_LIMIT_MAX = 1  # 1, or the organization-defined value documented in the SSP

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
    methods = {'ssh': services.get('ssh'), 'netconf ssh': services.get('netconf', {}).get('ssh')}
    methods = {name: settings for name, settings in methods.items() if settings is not None}
    if not methods:
        pytest.skip('SSH and NETCONF over SSH are not enabled: not applicable')
    failures = []
    for name, settings in methods.items():
        limit = value(settings, 'connection-limit')
        if limit is None:
            failures.append(f'{name} connection-limit is not set')
        elif int(limit) > CONNECTION_LIMIT_MAX:
            failures.append(f'{name} connection-limit is {limit}, at most {CONNECTION_LIMIT_MAX} allowed')
    assert not failures, '; '.join(failures)
