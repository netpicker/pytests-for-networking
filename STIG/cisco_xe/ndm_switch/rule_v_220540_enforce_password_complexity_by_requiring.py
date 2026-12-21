import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220540_enforce_password_complexity_by_requiring',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220540_enforce_password_complexity_by_requiring(configuration):
    """V-220540 (CISC-ND-000590, CAT II): The Cisco switch must be configured to enforce password complexity by
    requiring that at least one numeric character be used.

    Cisco IOS XE Switch NDM STIG V3R4 (02 Jul 2025).
    Check and fix text: rule_v_220540_enforce_password_complexity_by_requiring.ref

    Passes when the password policy of the local accounts (`aaa common-criteria policy`, the one named by `username ...
    common-criteria-policy`, or every policy when no account names one) has `numeric-count` 1 or more.
    """
    MINIMUM = 1  # numeric characters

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

    def policies():
        """{name: {setting: value}} of the password policies the local accounts use.

        The `aaa common-criteria policy` blocks named by `username ... common-criteria-policy <name>`; every policy
        when no account names one. A named policy that is not defined is {}."""
        defined = {}
        for line, children in commands('aaa common-criteria policy'):
            defined[line.split()[3]] = {child.split()[0]: child.split()[-1] for child, _ in children}
        used = {line.split()[line.split().index('common-criteria-policy') + 1] for line in lines('username')
                if 'common-criteria-policy' in line.split()[:-1]}
        return {name: defined.get(name, {}) for name in used} if used else defined

    found = policies()
    assert found, 'no aaa common-criteria policy: passwords are not checked against a policy'
    failures = []
    for name, settings in sorted(found.items()):
        if not settings:
            failures.append(f'password policy {name} is not defined')
        elif int(settings.get('numeric-count', 0)) < MINIMUM:
            failures.append(f"password policy {name} has numeric-count {settings.get('numeric-count', 'not set')}, "
                            f'{MINIMUM} required')
    assert not failures, '; '.join(failures)
