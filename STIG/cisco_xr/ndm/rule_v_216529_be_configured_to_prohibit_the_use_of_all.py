import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_216529_be_configured_to_prohibit_the_use_of_all',
    platform=['cisco_xr'],
)
def rule_v_216529_be_configured_to_prohibit_the_use_of_all(configuration):
    """V-216529 (CISC-ND-000470, CAT I): The Cisco router must be configured to be configured to prohibit the use of all
    unnecessary and nonsecure functions and services.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216529_be_configured_to_prohibit_the_use_of_all.ref

    Fails when a service in `PROHIBITED` is enabled (the STIG's examples): TCP/UDP small servers, the Telnet and
    TFTP servers, the HTTP client and Smart Call Home (`service call-home`, or `call-home` with `service active`).
    Set `CALL_HOME_ALLOWED` for legacy devices that need Call Home for Smart Licensing.
    """
    PROHIBITED = (  # (regex on a configuration line, service)
        (r'service ipv[46] (tcp|udp)-small-servers', 'TCP/UDP small servers'),
        (r'telnet( vrf \S+)? ipv[46] server', 'Telnet server'),
        (r'tftp( vrf \S+)? ipv[46] server', 'TFTP server'),
        (r'http client', 'HTTP client'),
    )
    CALL_HOME_ALLOWED = False  # True for legacy devices that need Call Home for Smart Licensing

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

    found = [f"{service}: '{line}'" for line, _ in tree for pattern, service in PROHIBITED
             if re.match(pattern + r'(\s|$)', line)]
    if not CALL_HOME_ALLOWED:
        found += [f"Smart Call Home: '{line}'" for line in lines('service call-home')]
        found += ["Smart Call Home: 'call-home / service active'" for _, children in commands('call-home')
                  if lines('service active', children)]
    assert not found, f'unnecessary or nonsecure services enabled: {"; ".join(found)}'
