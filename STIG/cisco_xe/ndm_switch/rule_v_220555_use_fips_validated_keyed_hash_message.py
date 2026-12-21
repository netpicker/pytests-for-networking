import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220555_use_fips_validated_keyed_hash_message',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220555_use_fips_validated_keyed_hash_message(configuration):
    """V-220555 (CISC-ND-001200, CAT I): The Cisco switch must be configured to use FIPS-validated Keyed-Hash Message
    Authentication Code (HMAC) to protect the integrity of remote maintenance sessions.

    Cisco IOS XE Switch NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_220555_use_fips_validated_keyed_hash_message.ref

    Passes with `ip ssh version 2` and `ip ssh server algorithm mac` listing only `FIPS_MACS` (SHA-2). A missing MAC
    list fails: the IOS-XE default includes hmac-sha1.
    """
    FIPS_MACS = ('hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha2-256-etm@openssh.com',
                 'hmac-sha2-512-etm@openssh.com')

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
    macs = [line.split()[5:] for line in lines('ip ssh server algorithm mac')]
    if not macs:
        failures.append('no ip ssh server algorithm mac: the default MACs include hmac-sha1')
    else:
        weak = [mac for mac in macs[0] if mac not in FIPS_MACS]
        if weak or not macs[0]:
            failures.append(f"SSH MACs not FIPS-validated SHA-2: {', '.join(weak) or 'none listed'}")
    assert not failures, '; '.join(failures)
