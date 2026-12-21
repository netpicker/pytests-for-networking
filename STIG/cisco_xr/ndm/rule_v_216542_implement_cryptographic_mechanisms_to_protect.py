import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_216542_implement_cryptographic_mechanisms_to_protect',
    platform=['cisco_xr'],
)
def rule_v_216542_implement_cryptographic_mechanisms_to_protect(configuration):
    """V-216542 (CISC-ND-001210, CAT I): The Cisco router must be configured to implement cryptographic mechanisms to
    protect the confidentiality of remote maintenance sessions.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216542_implement_cryptographic_mechanisms_to_protect.ref

    Passes when the SSH server is set to version 2 (`ssh server v2`) and `ssh server algorithms cipher`, when set,
    has no cipher outside `FIPS_CIPHERS`.
    """
    FIPS_CIPHERS = ('aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com',
                    'aes128-gcm', 'aes256-gcm')  # accepted SSH ciphers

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

    assert lines('ssh server v2'), 'no ssh server v2: SSH version 2 is not configured'
    ciphers = [word for line in lines('ssh server algorithms cipher') for word in line.split()[4:]]
    weak = [cipher for cipher in ciphers if cipher not in FIPS_CIPHERS]
    assert not weak, f'ssh server algorithms cipher has non-FIPS ciphers: {", ".join(weak)}'
