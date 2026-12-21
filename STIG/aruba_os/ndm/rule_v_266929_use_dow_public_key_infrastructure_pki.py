import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266929_use_dow_public_key_infrastructure_pki',
    platform=['aruba_os'],
)
def rule_v_266929_use_dow_public_key_infrastructure_pki(configuration):
    """V-266929 (ARBA-ND-000247, CAT I): AOS must be configured to use DoW public key infrastructure (PKI) as
    multifactor authentication (MFA) for interactive logins.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266929_use_dow_public_key_infrastructure_pki.ref

    Passes when the web UI accepts client certificates (`web-server profile` `mgmt-auth certificate`, the "Client
    certificate" option of the Admin Authentication Options) and every authentication server in the `aaa authentication
    mgmt` server group is an LDAP server with `key-attribute userPrincipalName`. Whether the trusted CAs are DoW CAs is
    not checked.
    """
    KEY_ATTRIBUTE = 'userPrincipalName'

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

    web = commands('web-server profile')
    auth = [word for line in lines('mgmt-auth', web[0][1] if web else []) for word in line.split()[1:]]
    assert 'certificate' in auth, 'web-server profile has no mgmt-auth certificate: client certificates are not used'

    settings = (commands('aaa authentication mgmt') or [['', []]])[0][1]
    groups = [line.split()[1] for line in lines('server-group', settings)]
    assert groups, 'aaa authentication mgmt has no server-group: administrators are not authenticated by a server'
    group = commands(f'aaa server-group {groups[-1]}')
    assert group, f'aaa server-group {groups[-1]} (aaa authentication mgmt) is not defined'
    servers = [line.split()[1] for line in lines('auth-server', group[0][1]) if line.split()[1] != 'Internal']

    assert servers, f'aaa server-group {groups[-1]} has no authentication server, only the Internal database'
    for name in servers:
        ldap = commands(f'aaa authentication-server ldap {name}')
        assert ldap, f'authentication server {name} is not an LDAP server'
        keys = [line.split()[1] for line in lines('key-attribute', ldap[0][1])]
        assert keys and keys[-1] == KEY_ATTRIBUTE, \
            f'LDAP server {name} key-attribute is {keys[-1] if keys else "not set"}, must be {KEY_ATTRIBUTE}'
