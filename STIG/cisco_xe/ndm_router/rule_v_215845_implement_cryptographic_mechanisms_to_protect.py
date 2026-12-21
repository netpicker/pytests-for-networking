import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_215845_implement_cryptographic_mechanisms_to_protect',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215845_implement_cryptographic_mechanisms_to_protect(configuration):
    """V-215845 (CISC-ND-001210, CAT I): The Cisco router must be configured to implement cryptographic mechanisms to
    protect the confidentiality of remote maintenance sessions.

    Cisco IOS XE Router NDM STIG V3R5 (02 Jul 2025).
    Check and fix text: rule_v_215845_implement_cryptographic_mechanisms_to_protect.ref

    Passes with `ip ssh version 2` and `ip ssh server algorithm encryption` listing only `FIPS_CIPHERS` (AES-CTR and
    AES-GCM). A missing cipher list fails (older defaults include CBC ciphers).
    """
    FIPS_CIPHERS = ('aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm', 'aes256-gcm',
                    'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com')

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

    failures = [] if lines('ip ssh version 2') else ['no ip ssh version 2']
    ciphers = [line.split()[5:] for line in lines('ip ssh server algorithm encryption')]
    if not ciphers:
        failures.append('no ip ssh server algorithm encryption: the SSH ciphers are not restricted')
    else:
        weak = [cipher for cipher in ciphers[0] if cipher not in FIPS_CIPHERS]
        if weak or not ciphers[0]:
            failures.append(f"SSH ciphers not FIPS 140-2 approved: {', '.join(weak) or 'none listed'}")
    assert not failures, '; '.join(failures)
