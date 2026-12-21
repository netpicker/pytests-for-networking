import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216537_record_time_stamps_for_log_records_that_can',
    platform=['cisco_xr'],
)
def rule_v_216537_record_time_stamps_for_log_records_that_can(configuration):
    """V-216537 (CISC-ND-001050, CAT II): The Cisco router must be configured to record time stamps for log records that
    can be mapped to Coordinated Universal Time (UTC) or Greenwich Mean Time (GMT).

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216537_record_time_stamps_for_log_records_that_can.ref

    IOS XR keeps UTC by default. Passes when log messages carry the date and time (no `service timestamps log
    uptime` or `disable`) and a `clock timezone` has a valid UTC offset (-12 to +14) or a named region.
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

    failures = [f'log messages have no date and time: {finding}' for finding in timestamp_findings()]
    for line in lines('clock timezone'):
        offset = (line.split() + [''])[3]
        if re.fullmatch(r'[+-]?\d{1,2}', offset):
            if not -12 <= int(offset) <= 14:
                failures.append(f"'{line}': offset is not a UTC offset")
        elif not re.fullmatch(r'[A-Za-z][\w/+-]*', offset):
            failures.append(f"'{line}': no UTC offset or region")
    assert not failures, '; '.join(failures)
