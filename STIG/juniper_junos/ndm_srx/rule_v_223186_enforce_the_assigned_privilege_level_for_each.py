import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_223186_enforce_the_assigned_privilege_level_for_each',
    platform=['juniper_junos'],
)
def rule_v_223186_enforce_the_assigned_privilege_level_for_each(configuration):
    """V-223186 (JUSX-DM-000025, CAT II): The Juniper SRX Services Gateway must enforce the assigned privilege level for
    each administrator and authorizations for access to all commands by assigning a login class to all AAA-authenticated
    users.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223186_enforce_the_assigned_privilege_level_for_each.ref

    Every `system login user` needs a login class defined under `system login class`, not a predefined one (super-user,
    operator, read-only, unauthorized). The template user `remote` may have the predefined class `unauthorized`, which
    blocks externally authenticated users without a class from the AAA server.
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
    users = node('system', 'login', 'user')
    if not users:
        pytest.skip('no login users in the configuration: not applicable')
    classes = node('system', 'login', 'class')
    failures = []
    for name, user in users.items():
        login_class = value(user, 'class')
        if name == 'remote' and login_class == 'unauthorized':
            continue
        if login_class is None:
            failures.append(f'user {name} has no login class')
        elif login_class in ('super-user', 'operator', 'read-only', 'unauthorized'):
            failures.append(f'user {name} has the predefined class {login_class}')
        elif login_class not in classes:
            failures.append(f'user {name} has class {login_class}, which is not defined')
    assert not failures, '; '.join(failures)
