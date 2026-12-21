import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220516_send_log_data_to_at_least_two_central_log_servers',
    platform=['cisco_nxos'],
)
def rule_v_220516_send_log_data_to_at_least_two_central_log_servers(configuration):
    """V-220516 (CISC-ND-001450, CAT I): The Cisco switch must be configured to send log data to at least two
    central log servers for the purpose of forwarding alerts to the administrators and the information system
    security officer (ISSO).

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220516_send_log_data_to_at_least_two_central_log_servers.ref

    Passes with two or more `logging server` hosts.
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

    def severity(command, position, default):
        """The severity level (0-7) at word `position` of a logging command, or the NX-OS default."""
        words = command.split()
        return int(words[position]) if len(words) > position and words[position].isdigit() else default

    def logging_servers():
        """{address: severity} of the `logging server` lines; NX-OS sends severity 5 and lower by default."""
        return {line.split()[2]: severity(line, 3, 5) for line in lines('logging server') if len(line.split()) > 2}

    hosts = logging_servers()
    assert len(hosts) >= 2, \
        f"{len(hosts)} logging server(s) configured, at least 2 required: {', '.join(hosts) or 'none'}"
