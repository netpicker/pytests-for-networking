import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_215814_display_the_standard_mandatory_dod_notice',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215814_display_the_standard_mandatory_dod_notice(configuration):
    """V-215814 (CISC-ND-000160, CAT II): The Cisco router must be configured to display the Standard Mandatory DoD
    Notice and Consent Banner before granting access to the device.

    Cisco IOS XE Router NDM STIG V3R7 (01 Apr 2026).
    Check and fix text: rule_v_215814_display_the_standard_mandatory_dod_notice.ref

    Passes when `banner login` contains the start of the DoD Notice and Consent Banner. Only the start of the banner is
    compared.
    """
    BANNER = 'You are accessing a U.S. Government (USG) Information System (IS)'  # start of the DoD banner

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

    banner = [children[0][0] for _, children in commands('banner login')]
    assert banner, 'no banner login: the DoD Notice and Consent Banner is not shown before login'
    text = ' '.join(banner[0].split())
    assert BANNER in text, f'banner login is not the DoD Notice and Consent Banner: {text[:80]}'
