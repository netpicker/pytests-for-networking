import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216526_generate_audit_records_when_successful',
    platform=['cisco_xr'],
)
def rule_v_216526_generate_audit_records_when_successful(configuration):
    """V-216526 (CISC-ND-000250, CAT II): The Cisco router must be configured to generate audit records when
    successful/unsuccessful attempts to logon with access privileges occur.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216526_generate_audit_records_when_successful.ref

    Logons are logged at severity informational. Passes when a syslog server receives severity informational
    (the default) or `logging buffered` keeps informational or debugging.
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

    def syslog_hosts():
        """{host: severity level} of the `logging <host>` syslog servers. The level is the line's `severity`, else
        the `logging trap` level, else informational (6); -1 when disabled."""
        levels = {'emergencies': 0, 'alerts': 1, 'critical': 2, 'error': 3, 'errors': 3, 'warning': 4, 'warnings': 4,
                  'notifications': 5, 'info': 6, 'informational': 6, 'debugging': 7}
        trap = 6
        for line in lines('logging trap'):
            trap = levels.get((line.split() + ['informational'])[2], -1)
        hosts = {}
        for line in lines('logging'):
            words = line.split()
            if len(words) < 2 or not ('.' in words[1] or ':' in words[1]):
                continue
            level = levels.get(words[words.index('severity') + 1], -1) if 'severity' in words[:-1] else trap
            hosts[words[1]] = max(level, hosts.get(words[1], -1))
        return hosts

    hosts = [host for host, level in syslog_hosts().items() if level >= 6]
    buffered = [line for line in lines('logging buffered') if line.split()[2:3] in (['informational'], ['debugging'])]
    assert hosts or buffered, \
        'logon events (severity informational) are not logged: no syslog server or logging buffered at informational'
