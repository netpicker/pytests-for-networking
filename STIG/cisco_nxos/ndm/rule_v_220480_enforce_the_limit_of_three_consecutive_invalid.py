import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220480_enforce_the_limit_of_three_consecutive_invalid',
    platform=['cisco_nxos'],
)
def rule_v_220480_enforce_the_limit_of_three_consecutive_invalid(configuration):
    """V-220480 (CISC-ND-000150, CAT II): The Cisco switch must be configured to enforce the limit of three
    consecutive invalid logon attempts, after which time it must disconnect the session.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220480_enforce_the_limit_of_three_consecutive_invalid.ref

    Passes with `ssh login-attempts` 3 or fewer; NX-OS allows 3 attempts by default (not shown in the running-
    config). The switch disconnects the session; locking out the account is up to the AAA server.
    """
    MAX_ATTEMPTS = 3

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

    attempts = [int(line.split()[2]) for line in lines('ssh login-attempts')]
    allowed = attempts[0] if attempts else 3
    assert allowed <= MAX_ATTEMPTS, f'ssh login-attempts is {allowed}, at most {MAX_ATTEMPTS} allowed'
