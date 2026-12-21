import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220503_use_fips_validated_keyed_hash_message',
    platform=['cisco_nxos'],
)
def rule_v_220503_use_fips_validated_keyed_hash_message(configuration):
    """V-220503 (CISC-ND-001200, CAT I): The Cisco switch must be configured to use FIPS-validated Keyed-Hash
    Message Authentication Code (HMAC) to protect the integrity of remote maintenance sessions.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220503_use_fips_validated_keyed_hash_message.ref

    Passes when `ssh macs` lists only FIPS-validated HMACs (`FIPS_MACS`). Fails when `ssh macs` is not set, as the
    NX-OS default list includes hmac-sha1. Skips when SSH is disabled (`no feature ssh`).
    """
    FIPS_MACS = ('hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha2-256-etm@openssh.com',
                 'hmac-sha2-512-etm@openssh.com')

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
    macs = lines('ssh macs')
    assert macs, 'ssh macs is not set: the NX-OS default MACs include hmac-sha1'
    weak = [mac for line in macs for mac in line.split()[2:] if mac not in FIPS_MACS]
    assert not weak, f"ssh macs allows MACs that are not FIPS-validated: {', '.join(weak)}"
