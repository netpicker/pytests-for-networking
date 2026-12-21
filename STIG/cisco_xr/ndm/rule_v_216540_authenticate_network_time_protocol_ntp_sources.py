import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216540_authenticate_network_time_protocol_ntp_sources',
    platform=['cisco_xr'],
)
def rule_v_216540_authenticate_network_time_protocol_ntp_sources(configuration):
    """V-216540 (CISC-ND-001150, CAT II): The Cisco router must be configured to authenticate Network Time Protocol
    (NTP) sources using authentication with FIPS-compliant algorithms.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216540_authenticate_network_time_protocol_ntp_sources.ref

    Skips when no NTP server is configured. Passes when `ntp` has `authenticate` and every `server` has a `key`
    that is a `trusted-key` and an `authentication-key` with an algorithm in `ALGORITHMS`.
    """
    ALGORITHMS = ('hmac-sha2',)  # FIPS-compliant NTP authentication (md5 is not)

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

    def ntp_servers():
        """{address: line} of the NTP servers: `server [vrf <vrf>] [ipv4|ipv6] <address> ...` under `ntp`."""
        found = {}
        for _, children in commands('ntp'):
            for line in lines('server', children):
                words = line.split()[1:]
                if words[:1] == ['vrf']:
                    words = words[2:]
                if words[:1] in (['ipv4'], ['ipv6']):
                    words = words[1:]
                if words:
                    found[words[0]] = line
        return found

    servers = ntp_servers()
    if not servers:
        pytest.skip('no NTP server configured (not applicable)')
    ntp = [child for _, children in commands('ntp') for child in children]
    keys = {line.split()[1]: line.split()[2] for line in lines('authentication-key', ntp)}
    trusted = {word for line in lines('trusted-key', ntp) for word in line.split()[1:]}
    failures = [] if lines('authenticate', ntp) else ['ntp has no authenticate']
    for address, line in servers.items():
        words = line.split()
        key = words[words.index('key') + 1] if 'key' in words[:-1] else None
        if key is None:
            failures.append(f'server {address} has no key')
        elif key not in keys:
            failures.append(f'server {address}: authentication-key {key} is not defined')
        elif keys[key] not in ALGORITHMS:
            failures.append(f'server {address}: authentication-key {key} uses {keys[key]}, not {"/".join(ALGORITHMS)}')
        elif key not in trusted:
            failures.append(f'server {address}: key {key} is not a trusted-key')
    assert not failures, '; '.join(failures)
