import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220501_encrypt_snmp_messages_using_a_fips_140_2_approved',
    platform=['cisco_nxos'],
)
def rule_v_220501_encrypt_snmp_messages_using_a_fips_140_2_approved(configuration):
    """V-220501 (CISC-ND-001140, CAT II): The Cisco switch must be configured to encrypt SNMP messages using a FIPS
    140-2 approved algorithm.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220501_encrypt_snmp_messages_using_a_fips_140_2_approved.ref

    Fails on SNMPv1/v2c communities and trap hosts, SNMPv3 trap hosts without `priv`, and SNMP users without `priv
    aes-128` (DES, or no privacy). Skips when no SNMP community, user or host is configured.
    """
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

    def snmp_users():
        """{name: words} of the `snmp-server user` lines; the words of all lines of a user, after the name."""
        found = {}
        for line in lines('snmp-server user'):
            words = line.split()
            if len(words) > 2:
                found.setdefault(words[2], []).extend(words[3:])
        return found

    def snmp_hosts():
        """[(host, version, level or community)] of the `snmp-server host` lines that send traps or informs."""
        found = []
        for line in lines('snmp-server host'):
            words = line.split()
            if len(words) < 5 or words[3] not in ('traps', 'informs'):
                continue
            if words[4] == 'version' and len(words) > 6:
                version = words[5]
                found.append((words[2], version, words[6] if version == '3' else 'community'))
            else:
                found.append((words[2], '1', 'community'))
        return found

    communities = lines('snmp-server community')
    users, hosts = snmp_users(), snmp_hosts()
    if not communities and not users and not hosts:
        pytest.skip('no SNMP communities, users or hosts in the configuration: not applicable')
    failures = [f"SNMP community {line.split()[2]} (SNMPv1/v2c) is not encrypted"
                for line in communities if len(line.split()) > 2]
    for name, words in users.items():
        if 'priv' not in words[:-1]:
            failures.append(f'SNMP user {name} has no privacy (encryption)')
        elif words[words.index('priv') + 1] != 'aes-128':
            failures.append(f'SNMP user {name} encrypts with DES, AES-128 required')
    failures += [f"SNMP host {host} uses {'SNMPv' + version if version != '3' else level}"
                 for host, version, level in hosts if version != '3' or level != 'priv']
    assert not failures, '; '.join(failures)
