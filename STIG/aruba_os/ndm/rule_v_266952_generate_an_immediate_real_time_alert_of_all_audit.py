import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266952_generate_an_immediate_real_time_alert_of_all_audit',
    platform=['aruba_os'],
)
def rule_v_266952_generate_an_immediate_real_time_alert_of_all_audit(configuration):
    """V-266952 (ARBA-ND-000295, CAT II): AOS must generate an immediate real-time alert of all audit failure events
    requiring real-time alerts.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266952_generate_an_immediate_real_time_alert_of_all_audit.ref

    Passes with an SNMP trap host (`snmp-server host`), traps enabled (`snmp-server enable trap`) and the `TRAPS`
    process traps not disabled (`snmp-server trap disable <trap>`).
    """
    TRAPS = ('wlsxProcessDied', 'wlsxProcessRestart')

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

    assert lines('snmp-server host'), 'no snmp-server host: audit failure traps are not sent'
    assert lines('snmp-server enable trap'), 'no snmp-server enable trap: SNMP traps are disabled'
    disabled = [trap for line in lines('snmp-server trap') if 'disable' in line.split()
                for trap in TRAPS if trap in line.split()]
    assert not disabled, f'SNMP trap(s) disabled: {", ".join(disabled)}'
