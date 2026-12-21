import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_216547_send_log_data_to_at_least_two_syslog_servers',
    platform=['cisco_xr'],
)
def rule_v_216547_send_log_data_to_at_least_two_syslog_servers(configuration):
    """V-216547 (CISC-ND-001450, CAT I): The Cisco router must be configured to send log data to at least two syslog
    servers for the purpose of forwarding alerts to the administrators and the information system security officer
    (ISSO).

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216547_send_log_data_to_at_least_two_syslog_servers.ref

    Passes when two or more syslog servers (`logging <host>`) are configured and not disabled.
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

    hosts = [host for host, level in syslog_hosts().items() if level >= 0]
    assert len(hosts) >= 2, f'{len(hosts)} syslog server(s) configured, two or more needed'
