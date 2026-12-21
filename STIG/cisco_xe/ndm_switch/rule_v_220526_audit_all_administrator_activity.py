import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220526_audit_all_administrator_activity',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220526_audit_all_administrator_activity(configuration):
    """V-220526 (CISC-ND-000210, CAT II): The Cisco device must be configured to audit all administrator activity.

    Cisco IOS XE Switch NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_220526_audit_all_administrator_activity.ref

    Passes with `logging userinfo` (logs privilege level changes) and the configuration change logger (`archive` > `log
    config` > `logging enable`).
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

    def archive_logging():
        """True when configuration changes are logged: `archive` > `log config` > `logging enable`."""
        return any(lines('logging enable', log) for _, archive in commands('archive')
                   for _, log in commands('log config', archive))

    failures = []
    if not lines('logging userinfo'):
        failures.append('no logging userinfo: privilege level changes are not logged')
    if not archive_logging():
        failures.append('configuration changes are not logged: no archive > log config > logging enable')
    assert not failures, '; '.join(failures)
