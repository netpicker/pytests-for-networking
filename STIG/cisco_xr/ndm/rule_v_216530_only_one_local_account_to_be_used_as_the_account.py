import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216530_only_one_local_account_to_be_used_as_the_account',
    platform=['cisco_xr'],
)
def rule_v_216530_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-216530 (CISC-ND-000490, CAT II): The Cisco router must be configured with only one local account to be used as
    the account of last resort in the event the authentication server is unavailable.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216530_only_one_local_account_to_be_used_as_the_account.ref

    Passes when there is exactly one `username` (`ACCOUNT_OF_LAST_RESORT` when set), not in the groups
    `root-system` or `root-lr`, and the login lists of the console and vty lines start with a server group and
    then fall back to `local`.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the one local account allowed; None accepts any one account
    PROHIBITED_GROUPS = ('root-system', 'root-lr')  # task groups the account of last resort must not have

    def iosxr(text):
        """The IOS XR configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line default` -> [['exec-timeout 5 0', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner login`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            banner = re.match(r'banner (\S+) (\^C|\S)(.*)', line)
            if banner:
                kind, delimiter, body = banner.groups()
                while delimiter not in body:
                    following = next(lines, None)
                    if following is None:
                        break
                    body += '\n' + following
                tree.append([f'banner {kind}', [[body.split(delimiter, 1)[0].strip(), []]]])
                stack = [(-1, tree)]
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    text = str(configuration or '')
    tree = iosxr(text)
    if '!! IOS XR Configuration' not in text and not any(line.split()[0] == 'hostname' for line, _ in tree):
        pytest.skip('no IOS XR running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def management_lines(console=True):
        """[(name, children)] of the lines used for management: `line console`, and for the vty lines the line
        templates the `vty-pool`s use (`line default` without a `vty-pool` or `line-template`). A line that is not
        configured has no children, so its defaults apply."""
        names = ['console'] if console else []
        pools = lines('vty-pool')
        if not pools:
            names.append('default')
        for line in pools:
            words = line.split()
            names.append(words[words.index('line-template') + 1] if 'line-template' in words[:-1] else 'default')
        found = []
        for name in dict.fromkeys(names):
            prefix = f'line {name}' if name in ('console', 'default') else f'line template {name}'
            found.append((prefix, [child for _, children in commands(prefix) for child in children]))
        return found

    def login_list(children):
        """(name, methods) of the login authentication list a line uses: `login authentication <name>`, else
        `default`. methods is the `aaa authentication login <name>` method list, None when it is not configured
        (login then uses the local accounts)."""
        names = [line.split()[2] for line in lines('login authentication', children)]
        name = names[0] if names else 'default'
        found = lines(f'aaa authentication login {name}')
        return name, (found[0].split()[4:] if found else None)

    users = {}
    for line, children in commands('username'):
        words = line.split()
        groups = [child.split()[1] for child in lines('group', children)]
        groups += [words[i + 1] for i in range(2, len(words) - 1) if words[i] == 'group']
        users.setdefault(words[1], []).extend(groups)
    assert users, 'no local account: configure one account of last resort'
    assert len(users) == 1, f'{len(users)} local accounts ({", ".join(users)}): only one account of last resort allowed'
    name, groups = next(iter(users.items()))
    failures = []
    if ACCOUNT_OF_LAST_RESORT is not None and name != ACCOUNT_OF_LAST_RESORT:
        failures.append(f'local account is {name}, not {ACCOUNT_OF_LAST_RESORT}')
    failures += [f'local account {name} is in group {group}' for group in groups if group in PROHIBITED_GROUPS]
    for where, children in management_lines():
        listname, methods = login_list(children)
        if methods is None or methods[:1] != ['group']:
            failures.append(f'{where}: login list {listname} does not use an authentication server first')
        elif 'local' not in methods:
            failures.append(f"{where}: login list {listname} has no fallback to local: '{' '.join(methods)}'")
    assert not failures, '; '.join(failures)
