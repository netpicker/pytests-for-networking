import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266928_prohibit_the_use_of_all_unnecessary',
    platform=['aruba_os'],
)
def rule_v_266928_prohibit_the_use_of_all_unnecessary(configuration):
    """V-266928 (ARBA-ND-000245, CAT I): AOS must be configured to prohibit the use of all unnecessary and/or nonsecure
    functions, ports, protocols, and/or services.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266928_prohibit_the_use_of_all_unnecessary.ref

    Passes when `firewall cp` denies TCP `DENIED_PORTS` from any source for IPv4 and IPv6 (the STIG's list), and OSPF is
    not configured (`router ospf`, `ip ospf`). Whether other functions, ports and services are needed is not checked.
    """
    DENIED_PORTS = (17, 8080, 8081, 8082, 8088)  # TCP ports the control plane firewall must deny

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

    ospf = lines('router ospf') + [line for _, children in tree for line in lines('ip ospf', children)]
    assert not ospf, f'OSPF is enabled: {ospf[0]}'
    denied = set()
    for line, children in commands('firewall cp'):
        for words in (entry.split() for entry in lines('', children)):
            if words[:3] not in (['ipv4', 'deny', 'any'], ['ipv6', 'deny', 'any']):
                continue
            if 'proto' not in words or words[words.index('proto') + 1] not in ('6', 'tcp') or 'ports' not in words:
                continue
            first, last = (int(port) for port in words[words.index('ports') + 1:words.index('ports') + 3])
            denied |= {(words[0], port) for port in DENIED_PORTS if first <= port <= last}
    missing = [f'{family} tcp {port}' for family in ('ipv4', 'ipv6') for port in DENIED_PORTS
               if (family, port) not in denied]
    assert not missing, f'firewall cp does not deny: {", ".join(missing)}'
