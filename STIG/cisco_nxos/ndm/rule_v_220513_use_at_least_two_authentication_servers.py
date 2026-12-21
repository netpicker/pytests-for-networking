import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220513_use_at_least_two_authentication_servers',
    platform=['cisco_nxos'],
)
def rule_v_220513_use_at_least_two_authentication_servers(configuration):
    """V-220513 (CISC-ND-001370, CAT I): The Cisco switch must be configured to use at least two authentication
    servers for the purpose of authenticating users prior to granting administrative access.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220513_use_at_least_two_authentication_servers.ref

    Passes when `aaa authentication login default` and `aaa authentication login console` both use AAA server groups
    with two or more servers between them.
    """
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

    failures = []
    for method in ('default', 'console'):
        login = lines(f'aaa authentication login {method}')
        named = groups(login[0]) if login else []
        found = set().union(*(servers(group) for group in named)) if named else set()
        if not named:
            failures.append(f'aaa authentication login {method} does not use an AAA server group')
        elif len(found) < 2:
            failures.append(f"aaa authentication login {method}: {len(found)} server(s) in group {', '.join(named)}, "
                            f"at least 2 required")
    assert not failures, '; '.join(failures)
