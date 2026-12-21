import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220487_only_one_local_account_to_be_used_as_the_account',
    platform=['cisco_nxos'],
)
def rule_v_220487_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-220487 (CISC-ND-000490, CAT II): The Cisco switch must be configured with only one local account to be used
    as the account of last resort in the event the authentication server is unavailable.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220487_only_one_local_account_to_be_used_as_the_account.ref

    Passes with exactly one local account (`username`), login authentication through an AAA server group (`aaa
    authentication login default group`) and the local fallback not disabled (`no aaa authentication login default
    fallback error local`). Whether the account's role fits troubleshooting is not checked.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the one local account allowed; None accepts any one account

    def nxos(text):
        """The NX-OS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line vty` -> [['exec-timeout 5', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner motd`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            banner = re.match(r'banner (\S+) (\S)(.*)', line)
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

    tree = nxos(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname', 'switchname', 'feature') for line, _ in tree):
        pytest.skip('no NX-OS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def servers(group):
        """The servers of an AAA server group: the `server` lines of `aaa group server radius|tacacs+|ldap <group>`,
        or every `radius-server host` / `tacacs-server host` for the built-in groups radius and tacacs+."""
        if group in ('radius', 'tacacs+'):
            return {line.split()[2] for line in lines(f"{group.rstrip('+')}-server host")}
        found = set()
        for kind in ('radius', 'tacacs+', 'ldap'):
            for _, children in commands(f'aaa group server {kind} {group}'):
                found |= {line.split()[1] for line in lines('server', children)}
        return found

    def groups(command):
        """The server groups after `group` in an `aaa ...` command line (`local` and `none` left out)."""
        words = command.split()
        if 'group' not in words:
            return []
        return [word for word in words[words.index('group') + 1:] if word not in ('local', 'none')]

    accounts = sorted({line.split()[1] for line in lines('username') if len(line.split()) > 1})
    failures = []
    if len(accounts) != 1:
        failures.append(f"{len(accounts)} local accounts, only one allowed: {', '.join(accounts) or 'none'}")
    elif ACCOUNT_OF_LAST_RESORT and accounts[0] != ACCOUNT_OF_LAST_RESORT:
        failures.append(f'local account {accounts[0]} is not the account of last resort {ACCOUNT_OF_LAST_RESORT}')
    login = lines('aaa authentication login default group')
    if not login or not any(servers(group) for group in groups(login[0])):
        failures.append('login authentication does not use an AAA server group: the local account is not a last resort')
    if lines('no aaa authentication login default fallback error local'):
        failures.append('fallback to the local account is disabled (no aaa authentication login default fallback '
                        'error local)')
    assert not failures, '; '.join(failures)
