import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216536_record_time_stamps_for_audit_records_that_meet',
    platform=['cisco_xr'],
)
def rule_v_216536_record_time_stamps_for_audit_records_that_meet(configuration):
    """V-216536 (CISC-ND-001040, CAT II): The Cisco router must record time stamps for audit records that meet a
    granularity of one second for a minimum degree of precision.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216536_record_time_stamps_for_audit_records_that_meet.ref

    IOS XR stamps log messages with the date and time (to the second) by default. Fails on `service timestamps
    disable` and on `service timestamps log uptime` or `log disable`.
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

    def timestamp_findings():
        """Why log messages have no date and time: `service timestamps disable`, `service timestamps log uptime` or
        `log disable`. IOS XR stamps log messages with the date and time by default."""
        findings = [f"'{line}'" for line in lines('service timestamps disable')]
        for line in lines('service timestamps log'):
            words = line.split()
            if words[3:4] in (['uptime'], ['disable']):
                findings.append(f"'{line}'")
        return findings

    findings = timestamp_findings()
    assert not findings, f'log messages have no date and time to the second: {", ".join(findings)}'
