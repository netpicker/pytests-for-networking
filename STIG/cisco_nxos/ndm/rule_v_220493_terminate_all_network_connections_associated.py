import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220493_terminate_all_network_connections_associated',
    platform=['cisco_nxos'],
)
def rule_v_220493_terminate_all_network_connections_associated(configuration):
    """V-220493 (CISC-ND-000720, CAT I): The Cisco switch must be configured to terminate all network connections
    associated with device management after five minutes of inactivity.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220493_terminate_all_network_connections_associated.ref

    Passes when `line console` and `line vty` have an `exec-timeout` of 1 to `IDLE_TIMEOUT_MAX` minutes. A missing
    exec-timeout, or 0, means no timeout.
    """
    IDLE_TIMEOUT_MAX = 5  # minutes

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

    failures = []
    for name in ('line console', 'line vty'):
        timeouts = [int(line.split()[1]) for _, children in commands(name) for line in lines('exec-timeout', children)]
        if not timeouts or not 0 < timeouts[0] <= IDLE_TIMEOUT_MAX:
            shown = f'exec-timeout {timeouts[0]}' if timeouts else 'no exec-timeout'
            failures.append(f'{name} has {shown}, 1 to {IDLE_TIMEOUT_MAX} minutes required')
    assert not failures, '; '.join(failures)
