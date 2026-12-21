import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220554_authenticate_network_time_protocol_ntp_sources',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220554_authenticate_network_time_protocol_ntp_sources(configuration):
    """V-220554 (CISC-ND-001150, CAT II): The Cisco switch must be configured to authenticate Network Time Protocol
    (NTP) sources using authentication that is cryptographically based.

    Cisco IOS XE Switch NDM STIG V3R4 (02 Jul 2025).
    Check and fix text: rule_v_220554_authenticate_network_time_protocol_ntp_sources.ref

    Passes with `ntp authenticate` and every `ntp server` using a `key` that is trusted (`ntp trusted-key`) and defined
    with an algorithm in `ALGORITHMS` (`ntp authentication-key <n> <algorithm> ...`). Skips when no NTP server is
    configured.
    """
    ALGORITHMS = ('hmac-sha2-256', 'cmac-aes-128')  # add 'md5' for releases without SHA-2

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

    def ntp_servers():
        """{address: key or None} of the `ntp server [vrf <vrf>] [ip|ipv6] <address> [key <n>] ...` lines."""
        found = {}
        for line in lines('ntp server'):
            words = line.split()[2:]
            if words[:1] == ['vrf']:
                words = words[2:]
            if words[:1] in (['ip'], ['ipv6']):
                words = words[1:]
            if words:
                found[words[0]] = words[words.index('key') + 1] if 'key' in words[:-1] else None
        return found

    found = ntp_servers()
    if not found:
        pytest.skip('no NTP servers in the configuration: not applicable')
    keys = {line.split()[2]: line.split()[3] for line in lines('ntp authentication-key') if len(line.split()) > 3}
    trusted = set()
    for line in lines('ntp trusted-key'):
        words = line.split()[2:]
        if len(words) == 3 and words[1] == '-' and words[0].isdigit() and words[2].isdigit():
            trusted |= {str(key) for key in range(int(words[0]), int(words[2]) + 1)}
        else:
            trusted |= set(words[:1])
    failures = [] if lines('ntp authenticate') else ['no ntp authenticate']
    for server, key in sorted(found.items()):
        if key is None:
            failures.append(f'NTP server {server} has no authentication key')
        elif key not in keys:
            failures.append(f'NTP server {server}: key {key} is not defined')
        elif keys[key] not in ALGORITHMS:
            failures.append(f'NTP server {server}: key {key} uses {keys[key]}, not {" or ".join(ALGORITHMS)}')
        elif key not in trusted:
            failures.append(f'NTP server {server}: key {key} is not a trusted key')
    assert not failures, '; '.join(failures)
