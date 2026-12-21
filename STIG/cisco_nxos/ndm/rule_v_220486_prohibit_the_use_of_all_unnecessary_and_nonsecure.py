import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220486_prohibit_the_use_of_all_unnecessary_and_nonsecure',
    platform=['cisco_nxos'],
)
def rule_v_220486_prohibit_the_use_of_all_unnecessary_and_nonsecure(configuration):
    """V-220486 (CISC-ND-000470, CAT I): The Cisco switch must be configured to prohibit the use of all unnecessary
    and nonsecure functions and services.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220486_prohibit_the_use_of_all_unnecessary_and_nonsecure.ref

    Fails when a feature in `PROHIBITED` is enabled (`feature <name>`). The list is the STIG's example; Telnet must
    always be disabled, the others only when operations don't need them.
    """
    PROHIBITED = ('telnet', 'dhcp', 'wccp', 'nxapi', 'imp')  # remove features the site needs; never telnet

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

    enabled = [line.split()[1] for line in lines('feature') if len(line.split()) > 1]
    found = [feature for feature in enabled if feature in PROHIBITED]
    assert not found, f"unnecessary or nonsecure features enabled: {', '.join(found)}"
