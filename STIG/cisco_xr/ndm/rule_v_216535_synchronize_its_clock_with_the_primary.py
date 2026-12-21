import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216535_synchronize_its_clock_with_the_primary',
    platform=['cisco_xr'],
)
def rule_v_216535_synchronize_its_clock_with_the_primary(configuration):
    """V-216535 (CISC-ND-001030, CAT II): The Cisco router must be configured to synchronize its clock with the primary
    and secondary time sources using redundant authoritative time sources.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216535_synchronize_its_clock_with_the_primary.ref

    Passes when `ntp` has two or more `server`s.
    """
    def iosxr(text):
        """The IOS XR configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line default` -> [['exec-timeout 5 0', []], ...].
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

    text = str(configuration or '')
    tree = iosxr(text)
    if '!! IOS XR Configuration' not in text and not any(line.split()[0] == 'hostname' for line, _ in tree):
        pytest.skip('no IOS XR running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def ntp_servers():
        """{address: line} of the NTP servers: `server [vrf <vrf>] [ipv4|ipv6] <address> ...` under `ntp`."""
        found = {}
        for _, children in commands('ntp'):
            for line in lines('server', children):
                words = line.split()[1:]
                if words[:1] == ['vrf']:
                    words = words[2:]
                if words[:1] in (['ipv4'], ['ipv6']):
                    words = words[1:]
                if words:
                    found[words[0]] = line
        return found

    servers = ntp_servers()
    assert len(servers) >= 2, f'{len(servers)} NTP server(s) configured, two or more needed'
