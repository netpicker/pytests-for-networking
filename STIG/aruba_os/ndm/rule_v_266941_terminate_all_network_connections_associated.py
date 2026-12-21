import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266941_terminate_all_network_connections_associated',
    platform=['aruba_os'],
)
def rule_v_266941_terminate_all_network_connections_associated(configuration):
    """V-266941 (ARBA-ND-000267, CAT I): AOS must terminate all network connections associated with a device management
    session at the end of the session, or the session must be terminated after five minutes of inactivity except to
    fulfill documented and validated mission requirements.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266941_terminate_all_network_connections_associated.ref

    Passes with `loginsession timeout` 1 to `IDLE_MINUTES` (CLI, default 15) and `web-server profile` `session-timeout`
    of at most `IDLE_SECONDS` (web UI, default 900).
    """
    IDLE_MINUTES = 5
    IDLE_SECONDS = 300

    def aos(text):
        """The ArubaOS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `aaa password-policy mgmt` -> [['enable', []], ...].
        `!` closes a block, blank lines are left out and double quotes are removed. A banner is one line,
        `banner motd`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if line.startswith('!'):
                stack = [(-1, tree)]
                continue
            if not line:
                continue
            banner = re.match(r'banner (motd) (\S)(.*)', line)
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
            node = [line.replace('"', ''), []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = aos(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname', 'mgmt-user', 'controller-ip') for line, _ in tree):
        pytest.skip('no ArubaOS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    timeouts = [line.split()[2] for line in lines('loginsession timeout')]
    minutes = int(timeouts[-1]) if timeouts else 15
    assert 0 < minutes <= IDLE_MINUTES, f'loginsession timeout is {minutes} minutes, at most {IDLE_MINUTES}'
    web = commands('web-server profile')
    timeouts = [line.split()[1] for line in lines('session-timeout', web[0][1] if web else [])]
    seconds = int(timeouts[-1]) if timeouts else 900
    assert seconds <= IDLE_SECONDS, f'web-server profile session-timeout is {seconds} seconds, at most {IDLE_SECONDS}'
