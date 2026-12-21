import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220549_synchronize_its_clock_with_the_primary',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220549_synchronize_its_clock_with_the_primary(configuration):
    """V-220549 (CISC-ND-001030, CAT II): The Cisco switch must be configured to synchronize its clock with the primary
    and secondary time sources using redundant authoritative time sources.

    Cisco IOS XE Switch NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_220549_synchronize_its_clock_with_the_primary.ref

    Passes with two or more `ntp server` addresses.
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

    def ntp_servers():
        """{address: key or None} of the `ntp server [vrf <vrf>] [ip|ipv6] <address> [key <n>] ...` lines."""
        found = {}
        for line in lines('ntp server'):
            words = line.split()[2:]
            if words[:1] == ['vrf']:
                words = words[2:]
            if words[:1] in (['ip'], ['ipv6']):
                words = words[1:]
            if words:
                found[words[0]] = words[words.index('key') + 1] if 'key' in words[:-1] else None
        return found

    found = sorted(ntp_servers())
    assert len(found) >= 2, f"{len(found)} NTP server(s) ({', '.join(found) or 'none'}), at least 2 required"
