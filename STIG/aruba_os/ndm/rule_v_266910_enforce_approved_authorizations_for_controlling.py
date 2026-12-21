import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266910_enforce_approved_authorizations_for_controlling',
    platform=['aruba_os'],
)
def rule_v_266910_enforce_approved_authorizations_for_controlling(configuration):
    """V-266910 (ARBA-ND-000213, CAT II): AOS must enforce approved authorizations for controlling the flow of
    management information within the network device based on information flow control policies.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266910_enforce_approved_authorizations_for_controlling.ref

    Passes when the session ACLs applied to active ports (`interface gigabitethernet` or `port-channel` without
    `shutdown`, `ip access-group <acl> session`) are defined and end with `any any any deny log` for IPv4 and `ipv6 any
    any any deny log` for IPv6. Fails when no active port applies a session ACL. Whether the permitted networks are the
    management networks is not checked.
    """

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

    applied = []
    for line, children in commands('interface'):
        if line.split()[1:2] not in (['gigabitethernet'], ['port-channel']) or lines('shutdown', children):
            continue
        for group in lines('ip access-group', children):
            words = group.split()
            if 'session' in words:
                applied += [word for word in words[2:] if word not in ('session', 'in', 'out')]
    assert applied, 'no active port applies a session ACL (ip access-group <acl> session)'
    for name in dict.fromkeys(applied):
        acl = commands(f'ip access-list session {name}')
        assert acl, f'session ACL {name} is applied but not defined'
        entries = [line.split() for line, _ in acl[0][1]]
        for family, rules in (('IPv4', [e for e in entries if e[0] != 'ipv6']),
                              ('IPv6', [e[1:] for e in entries if e[0] == 'ipv6'])):
            last = rules[-1] if rules else []
            assert last[:4] == ['any', 'any', 'any', 'deny'] and 'log' in last, \
                f'session ACL {name} does not end with an {family} "any any any deny log" entry'
