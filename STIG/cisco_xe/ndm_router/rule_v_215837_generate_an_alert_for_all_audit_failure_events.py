import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_215837_generate_an_alert_for_all_audit_failure_events',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215837_generate_an_alert_for_all_audit_failure_events(configuration):
    """V-215837 (CISC-ND-001000, CAT II): The Cisco router must be configured to generate an alert for all audit failure
    events.

    Cisco IOS XE Router NDM STIG V3R5 (02 Jul 2025).
    Check and fix text: rule_v_215837_generate_an_alert_for_all_audit_failure_events.ref

    Passes when syslog messages of severity `MIN_LEVEL` (critical) and more severe are sent: `logging trap` critical or
    a lower severity (the default informational is not shown). Fails on `no logging trap` or `logging trap
    emergencies|alerts`.
    """
    MIN_LEVEL = 'critical'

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

    levels = ['emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging']
    assert not lines('no logging trap'), 'no logging trap: no messages are sent to the syslog servers'
    trap = [line.split()[2] for line in lines('logging trap') if len(line.split()) > 2]
    level = trap[0] if trap else 'informational'
    number = int(level) if level.isdigit() else levels.index(level) if level in levels else 6
    assert number >= levels.index(MIN_LEVEL), f'logging trap {level}: {MIN_LEVEL} messages are not sent'
