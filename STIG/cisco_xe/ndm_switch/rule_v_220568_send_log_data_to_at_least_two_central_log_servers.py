import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220568_send_log_data_to_at_least_two_central_log_servers',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220568_send_log_data_to_at_least_two_central_log_servers(configuration):
    """V-220568 (CISC-ND-001450, CAT I): The Cisco switch must be configured to send log data to at least two central
    log servers for the purpose of forwarding alerts to the administrators and the information system security officer
    (ISSO).

    Cisco IOS XE Switch NDM STIG V3R4 (02 Jul 2025).
    Check and fix text: rule_v_220568_send_log_data_to_at_least_two_central_log_servers.ref

    Passes with two or more syslog servers (`logging host <address>`, or `logging <address>`).
    """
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

    found = set()
    for line in lines('logging'):
        words = line.split()[1:]
        if words[:1] == ['host']:
            words = words[1:]
            if words[:1] == ['ipv6']:
                words = words[1:]
        elif not (words and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', words[0])):
            continue
        if words:
            found.add(words[0])
    assert len(found) >= 2, f"{len(found)} syslog server(s) ({', '.join(sorted(found)) or 'none'}), at least 2 required"
