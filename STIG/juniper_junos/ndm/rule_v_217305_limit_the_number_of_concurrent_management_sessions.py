import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_217305_limit_the_number_of_concurrent_management_sessions',
    platform=['juniper_junos'],
)
def rule_v_217305_limit_the_number_of_concurrent_management_sessions(configuration):
    """V-217305 (JUNI-ND-000010, CAT II): The Juniper router must be configured to limit the number of concurrent
    management sessions to an organization-defined number.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217305_limit_the_number_of_concurrent_management_sessions.ref

    Passes when `connection-limit` and `max-sessions-per-connection` are set on SSH (at most the maximums when they
    are set). Skips when SSH is not enabled.
    """
    CONNECTION_LIMIT_MAX = None  # organization-defined maximum of SSH connections, e.g. 3; None: any
    SESSIONS_PER_CONNECTION_MAX = None  # organization-defined maximum, e.g. 3; None: any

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
    failures = []
    for setting, maximum in (('connection-limit', CONNECTION_LIMIT_MAX),
                             ('max-sessions-per-connection', SESSIONS_PER_CONNECTION_MAX)):
        limit = value(services['ssh'], setting)
        if limit is None:
            failures.append(f'ssh {setting} is not set')
        elif maximum is not None and int(limit) > maximum:
            failures.append(f'ssh {setting} is {limit}, at most {maximum} allowed')
    assert not failures, '; '.join(failures)
