import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220502_authenticate_network_time_protocol_ntp_sources',
    platform=['cisco_nxos'],
)
def rule_v_220502_authenticate_network_time_protocol_ntp_sources(configuration):
    """V-220502 (CISC-ND-001150, CAT II): The Cisco switch must be configured to authenticate Network Time Protocol
    (NTP) sources using authentication with FIPS-compliant algorithms.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220502_authenticate_network_time_protocol_ntp_sources.ref

    Passes when `ntp authenticate` is on and every `ntp server` / `ntp peer` has a `key` that is a defined `ntp
    authentication-key` with an algorithm in `ALGORITHMS` and an `ntp trusted-key`. NX-OS only offers MD5, which the
    STIG accepts as a partial mitigation and a permanent finding. Skips when no NTP server is configured.
    """
    ALGORITHMS = ('md5',)  # NX-OS only has MD5: the STIG keeps this a permanent finding; () fails it

    def nxos(text):
        """The NX-OS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line vty` -> [['exec-timeout 5', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner motd`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            banner = re.match(r'banner (\S+) (\S)(.*)', line)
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

    tree = nxos(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname', 'switchname', 'feature') for line, _ in tree):
        pytest.skip('no NX-OS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    sources = lines('ntp server') + lines('ntp peer')
    if not sources:
        pytest.skip('no NTP servers in the configuration: not applicable')
    keys = {line.split()[2]: line.split()[3] for line in lines('ntp authentication-key') if len(line.split()) > 3}
    trusted = {line.split()[2] for line in lines('ntp trusted-key') if len(line.split()) > 2}
    failures = [] if lines('ntp authenticate') else ['ntp authenticate is not set']
    for line in sources:
        words = line.split()
        key = words[words.index('key') + 1] if 'key' in words[:-1] else None
        if key is None:
            failures.append(f'NTP {words[1]} {words[2]} has no key')
        elif key not in keys:
            failures.append(f'NTP {words[1]} {words[2]} key {key} is not a defined authentication-key')
        elif keys[key] not in ALGORITHMS:
            failures.append(f"NTP authentication-key {key} uses {keys[key]}, "
                            f"not one of {', '.join(ALGORITHMS) or 'none'}")
        elif key not in trusted:
            failures.append(f'NTP {words[1]} {words[2]} key {key} is not a trusted-key')
    assert not failures, '; '.join(failures)
