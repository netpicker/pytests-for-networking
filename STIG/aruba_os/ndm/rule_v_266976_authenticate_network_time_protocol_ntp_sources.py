import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266976_authenticate_network_time_protocol_ntp_sources',
    platform=['aruba_os'],
)
def rule_v_266976_authenticate_network_time_protocol_ntp_sources(configuration):
    """V-266976 (ARBA-ND-000347, CAT II): AOS must authenticate Network Time Protocol (NTP) sources using authentication
    that is cryptographically based.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266976_authenticate_network_time_protocol_ntp_sources.ref

    Passes with `ntp authenticate` and every NTP server using a key (`ntp server ... key <id>`) that is trusted (`ntp
    trusted-key`) and defined with an `ALGORITHMS` algorithm (`ntp authentication-key <id> sha1`). Skips when no NTP
    server is configured.
    """
    ALGORITHMS = ('sha1',)  # NTP key algorithms accepted (ArubaOS offers md5 and sha1)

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

    servers = [line.split() for line in lines('ntp server')]
    if not servers:
        pytest.skip('no NTP server configured')
    assert lines('ntp authenticate'), 'no ntp authenticate: NTP authentication is disabled'
    trusted = {key for line in lines('ntp trusted-key') for key in line.split()[2:]}
    algorithms = {line.split()[2]: line.split()[3] for line in lines('ntp authentication-key') if len(line.split()) > 3}
    for words in servers:
        key = words[words.index('key') + 1] if 'key' in words[:-1] else None
        assert key, f'NTP server {words[2]} has no authentication key'
        assert key in trusted, f'NTP server {words[2]} key {key} is not a trusted-key'
        assert algorithms.get(key) in ALGORITHMS, \
            f'NTP server {words[2]} key {key} algorithm is {algorithms.get(key, "not defined")}, ' \
            f'must be {" or ".join(ALGORITHMS)}'
