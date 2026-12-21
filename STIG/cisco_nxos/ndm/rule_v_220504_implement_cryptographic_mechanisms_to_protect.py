import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220504_implement_cryptographic_mechanisms_to_protect',
    platform=['cisco_nxos'],
)
def rule_v_220504_implement_cryptographic_mechanisms_to_protect(configuration):
    """V-220504 (CISC-ND-001210, CAT I): The Cisco switch must be configured to implement cryptographic mechanisms
    to protect the confidentiality of remote maintenance sessions.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220504_implement_cryptographic_mechanisms_to_protect.ref

    Passes when `ssh ciphers` lists only FIPS-approved ciphers (`FIPS_CIPHERS`) and `ssh cipher-mode weak` (CBC
    ciphers) is not set. Fails when `ssh ciphers` is not set, as in the STIG check. Skips when SSH is disabled (`no
    feature ssh`).
    """
    FIPS_CIPHERS = ('aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm@openssh.com',
                    'aes256-gcm@openssh.com')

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

    if 'no feature ssh' in lines('no feature'):
        pytest.skip('SSH is disabled (no feature ssh): not applicable')
    failures = ['ssh cipher-mode weak enables CBC ciphers'] if lines('ssh cipher-mode weak') else []
    ciphers = lines('ssh ciphers')
    if not ciphers:
        failures.append('ssh ciphers is not set: the ciphers are not limited to FIPS-approved ones')
    weak = [cipher for line in ciphers for cipher in line.split()[2:] if cipher not in FIPS_CIPHERS]
    if weak:
        failures.append(f"ssh ciphers allows ciphers that are not FIPS-approved: {', '.join(weak)}")
    assert not failures, '; '.join(failures)
