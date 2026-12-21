import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253901_only_one_local_account_to_be_used_as_the_account',
    platform=['juniper_junos'],
)
def rule_v_253901_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-253901 (JUEX-NM-000240, CAT II): The Juniper EX switch must be configured with only one local account to be
    used as the account of last resort in the event the authentication server is unavailable.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253901_only_one_local_account_to_be_used_as_the_account.ref

    Local accounts are `system login user`s with an `authentication` (password or SSH key); template users for remote
    authentication have none. Passes with exactly one local account, an `authentication-order` that starts with
    `radius`, `tacplus` or `ldaps`, and SSH `root-login` not set to `allow` or `deny-password` (default deny). The root
    account (`root-authentication`) is not counted.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the one local account allowed, e.g. 'LAST_RESORT'; None: any one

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

    system = required('system')
    failures = []
    order = list(system.get('authentication-order', {}))
    if not order or order[0] not in ('radius', 'tacplus', 'ldaps'):
        failures.append("authentication-order doesn't start with an authentication server: the local accounts "
                        "aren't a last resort")
    local = [name for name, user in node('system', 'login', 'user').items() if user.get('authentication')]
    if len(local) != 1:
        failures.append(f"{len(local)} local accounts with a password or key ({', '.join(local) or 'none'}), "
                        f"exactly one allowed")
    elif ACCOUNT_OF_LAST_RESORT and local != [ACCOUNT_OF_LAST_RESORT]:
        failures.append(f'local account {local[0]} is not the account of last resort {ACCOUNT_OF_LAST_RESORT}')
    root_login = value(node('system', 'services', 'ssh'), 'root-login', 'deny')
    if root_login != 'deny':
        failures.append(f'ssh root-login is {root_login}: direct root logon must be denied')
    assert not failures, '; '.join(failures)
