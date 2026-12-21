import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266958_authenticate_snmp_messages_using_a_fips_validated',
    platform=['aruba_os'],
)
def rule_v_266958_authenticate_snmp_messages_using_a_fips_validated(configuration):
    """V-266958 (ARBA-ND-000310, CAT II): AOS must be configured to authenticate SNMP messages using a FIPS-validated
    Keyed-Hash Message Authentication Code (HMAC).

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266958_authenticate_snmp_messages_using_a_fips_validated.ref

    Passes when every SNMP user authenticates with SHA (`auth-prot sha`). SNMPv1/v2c communities, which can't
    authenticate with an HMAC, fail. Skips when SNMP has no user and no community.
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

    users = [line.split() for line in lines('snmp-server user')]
    communities = lines('snmp-server community')
    if not users and not communities:
        pytest.skip('SNMP has no user and no community')
    assert not communities, f'SNMPv1/v2c community configured: {communities[0].split()[2]}'
    for words in users:
        auth = words[words.index('auth-prot') + 1] if 'auth-prot' in words[:-1] else 'none'
        assert auth.lower().startswith('sha'), f'SNMP user {words[2]} authentication is {auth}, must be SHA'
