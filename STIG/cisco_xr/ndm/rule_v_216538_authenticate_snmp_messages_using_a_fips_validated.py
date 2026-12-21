import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216538_authenticate_snmp_messages_using_a_fips_validated',
    platform=['cisco_xr'],
)
def rule_v_216538_authenticate_snmp_messages_using_a_fips_validated(configuration):
    """V-216538 (CISC-ND-001130, CAT II): The Cisco router must be configured to authenticate SNMP messages using a
    FIPS-validated Keyed-Hash Message Authentication Code (HMAC).

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216538_authenticate_snmp_messages_using_a_fips_validated.ref

    Skips when SNMP has no community, user, group or host. Fails on SNMPv1/v2c communities, groups, users and
    trap hosts, on `noauth`, and on SNMPv3 users whose `auth` is not in `FIPS_AUTHENTICATION`.
    """
    FIPS_AUTHENTICATION = ('sha',)  # accepted SNMPv3 authentication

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

    kinds = ('community', 'user', 'group', 'host')
    communities, users, groups, hosts = (lines(f'snmp-server {kind}') for kind in kinds)
    if not (communities or users or groups or hosts):
        pytest.skip('SNMP is not configured (not applicable)')
    failures = [f'{len(communities)} SNMPv1/v2c communities'] if communities else []
    for line in groups:
        words = line.split()
        if words[3:4] != ['v3']:
            failures.append(f'group {words[2]} is not SNMPv3')
        elif words[4:5] == ['noauth']:
            failures.append(f'group {words[2]} has no authentication (noauth)')
    for line in users:
        words = line.split()
        auth = words[words.index('auth') + 1] if 'auth' in words[:-1] else None
        if words[4:5] != ['v3']:
            failures.append(f'user {words[2]} is not SNMPv3')
        elif auth not in FIPS_AUTHENTICATION:
            failures.append(f'user {words[2]} authentication is {auth or "none"}, not {"/".join(FIPS_AUTHENTICATION)}')
    for line in hosts:
        words = line.split()
        version = words[words.index('version') + 1] if 'version' in words[:-1] else '1'
        if version != '3':
            failures.append(f'host {words[2]} uses SNMPv{version}')
        elif 'noauth' in words:
            failures.append(f'host {words[2]} has no authentication (noauth)')
    assert not failures, '; '.join(failures)
