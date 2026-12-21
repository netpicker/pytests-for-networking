import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220544_terminate_all_network_connections_associated',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220544_terminate_all_network_connections_associated(configuration):
    """V-220544 (CISC-ND-000720, CAT I): The Cisco switch must be configured to terminate all network connections
    associated with device management after five minutes of inactivity.

    Cisco IOS XE Switch NDM STIG V3R4 (02 Jul 2025).
    Check and fix text: rule_v_220544_terminate_all_network_connections_associated.ref

    Passes when `line con 0` and every `line vty` range that accepts connections have an `exec-timeout` of at most
    `IDLE_TIMEOUT_MAX` minutes (not 0; a missing exec-timeout is the default 10 minutes), and the HTTP server's `ip http
    timeout-policy idle` (default 180 seconds) is at most that long.
    """
    IDLE_TIMEOUT_MAX = 5  # minutes

    def ios(text):
        """The IOS-XE configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line vty 0 4` -> [['exec-timeout 5 0', []], ...].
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

    tree = ios(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname') for line, _ in tree):
        pytest.skip('no IOS-XE running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def vty_lines():
        """The [line, children] of the `line vty` ranges that accept connections (not `transport input none`)."""
        return [node for node in commands('line vty') if lines('transport input', node[1]) != ['transport input none']]

    def http_enabled():
        """True when the HTTP or HTTPS server is on (`ip http server` / `ip http secure-server`)."""
        return bool(lines('ip http server') or lines('ip http secure-server'))

    failures = []
    for line, children in commands('line con') + vty_lines():
        timeout = [entry.split()[1:3] for entry in lines('exec-timeout', children)]
        seconds = int(timeout[0][0]) * 60 + int((timeout[0] + ['0'])[1]) if timeout else 600
        if not 0 < seconds <= IDLE_TIMEOUT_MAX * 60:
            shown = f"exec-timeout {' '.join(timeout[0])}" if timeout else 'no exec-timeout (10 minutes)'
            failures.append(f'{line} has {shown}, at most {IDLE_TIMEOUT_MAX} minutes required')
    if http_enabled():
        idle = [line.split()[4] for line in lines('ip http timeout-policy idle') if len(line.split()) > 4]
        if idle and int(idle[0]) > IDLE_TIMEOUT_MAX * 60:
            failures.append(f'ip http timeout-policy idle {idle[0]}, at most {IDLE_TIMEOUT_MAX * 60} seconds required')
    assert not failures, '; '.join(failures)
