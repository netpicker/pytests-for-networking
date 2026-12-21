import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266948_enforce_role_based_access_control_policies_over',
    platform=['aruba_os'],
)
def rule_v_266948_enforce_role_based_access_control_policies_over(configuration):
    """V-266948 (ARBA-ND-000287, CAT II): AOS must enforce role-based access control policies over defined subjects and
    objects.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266948_enforce_role_based_access_control_policies_over.ref

    Passes when `aaa authentication mgmt` is enabled, its default role is `root` (the ArubaOS default, not shown when
    unchanged) and its server group holds at least one LDAP server (the enterprise LDAP server group).
    """
    DEFAULT_ROLE = 'root'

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

    assert commands('aaa authentication mgmt'), 'no aaa authentication mgmt: role-based access control is not enforced'

    settings = (commands('aaa authentication mgmt') or [['', []]])[0][1]
    groups = [line.split()[1] for line in lines('server-group', settings)]
    assert groups, 'aaa authentication mgmt has no server-group: administrators are not authenticated by a server'
    group = commands(f'aaa server-group {groups[-1]}')
    assert group, f'aaa server-group {groups[-1]} (aaa authentication mgmt) is not defined'
    servers = [line.split()[1] for line in lines('auth-server', group[0][1]) if line.split()[1] != 'Internal']

    assert lines('enable', settings), 'aaa authentication mgmt is not enabled (enable)'
    roles = [line.split()[1] for line in lines('default-role', settings)]
    role = roles[-1] if roles else 'root'
    assert role == DEFAULT_ROLE, f'aaa authentication mgmt default-role is {role}, must be {DEFAULT_ROLE}'
    ldap = [name for name in servers if commands(f'aaa authentication-server ldap {name}')]
    assert ldap, f'aaa server-group {groups[-1]} has no LDAP server'
