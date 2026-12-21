import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266937_transmit_only_encrypted_representations',
    platform=['aruba_os'],
)
def rule_v_266937_transmit_only_encrypted_representations(configuration):
    """V-266937 (ARBA-ND-000259, CAT I): AOS must transmit only encrypted representations of passwords.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266937_transmit_only_encrypted_representations.ref

    Passes when every LDAP authentication server uses `authport 636` (the default is 389) and every SNMP user has AES
    privacy (`priv-prot AES`). Skips when there is no LDAP server and no SNMP user.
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

    servers = [(line.split()[3], children) for line, children in commands('aaa authentication-server ldap')]
    users = [line.split() for line in lines('snmp-server user')]
    if not servers and not users:
        pytest.skip('no LDAP authentication server and no SNMP user')
    for name, children in servers:
        ports = [line.split()[1] for line in lines('authport', children)]
        port = ports[-1] if ports else '389'
        assert port == '636', f'LDAP server {name} authport is {port}, must be 636'
    for words in users:
        privacy = words[words.index('priv-prot') + 1] if 'priv-prot' in words[:-1] else 'none'
        assert privacy.lower().startswith('aes'), f'SNMP user {words[2]} privacy is {privacy}, must be AES'
