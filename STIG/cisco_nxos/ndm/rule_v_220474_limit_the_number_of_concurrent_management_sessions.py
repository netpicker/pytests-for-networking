import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220474_limit_the_number_of_concurrent_management_sessions',
    platform=['cisco_nxos'],
)
def rule_v_220474_limit_the_number_of_concurrent_management_sessions(configuration):
    """V-220474 (CISC-ND-000010, CAT II): The Cisco switch must be configured to limit the number of concurrent
    management sessions to an organization-defined number.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220474_limit_the_number_of_concurrent_management_sessions.ref

    Passes when `line vty` has a `session-limit` (NX-OS default 32, not shown), at most `SESSION_LIMIT_MAX` when
    that is set.
    """
    SESSION_LIMIT_MAX = None  # organization-defined maximum; None only requires a session-limit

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

    vty = commands('line vty')
    limits = [int(line.split()[1]) for _, children in vty for line in lines('session-limit', children)]
    assert limits, 'line vty has no session-limit: concurrent management sessions are not limited'
    if SESSION_LIMIT_MAX is not None:
        assert limits[0] <= SESSION_LIMIT_MAX, \
            f'line vty session-limit is {limits[0]}, at most {SESSION_LIMIT_MAX} allowed'
