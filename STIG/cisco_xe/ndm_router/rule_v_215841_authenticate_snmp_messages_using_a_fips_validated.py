import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_215841_authenticate_snmp_messages_using_a_fips_validated',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215841_authenticate_snmp_messages_using_a_fips_validated(configuration):
    """V-215841 (CISC-ND-001130, CAT II): The Cisco router must be configured to authenticate SNMP messages using a
    FIPS-validated Keyed-Hash Message Authentication Code (HMAC).

    Cisco IOS XE Router NDM STIG V3R5 (02 Jul 2025).
    Check and fix text: rule_v_215841_authenticate_snmp_messages_using_a_fips_validated.ref

    Fails on SNMPv1/v2c (`snmp-server community`, v1/v2c groups and hosts) and SNMPv3 without authentication (`noauth`
    groups and hosts). The authentication algorithm of SNMP users is checked only when `snmp-server user` lines are in
    the backup (IOS-XE usually leaves them out; see `show snmp user`). Skips when SNMP is not configured.
    """
    FIPS_AUTHENTICATION = ('sha', 'sha-2')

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

    def snmp():
        """The SNMP configuration: (communities, groups, users, hosts).

        communities: names of `snmp-server community`; groups: {name: (version, level)} of `snmp-server group`;
        users: {name: (version, auth, priv)} of `snmp-server user` (IOS-XE rarely shows these); hosts: [(address,
        version, level)] of `snmp-server host`, version 1 without `version`.
        """
        communities = [line.split()[2] for line in lines('snmp-server community') if len(line.split()) > 2]
        groups, users, hosts = {}, {}, []
        for line in lines('snmp-server group'):
            words = line.split()
            if len(words) > 3:
                level = words[4] if words[3] == 'v3' and len(words) > 4 and words[4] in ('auth', 'noauth', 'priv') \
                    else 'noauth'
                groups[words[2]] = (words[3], level)
        for line in lines('snmp-server user'):
            words = line.split()
            if len(words) > 4:
                auth = words[words.index('auth') + 1] if 'auth' in words[:-1] else None
                priv = words[words.index('priv') + 1] if 'priv' in words[:-1] else None
                users[words[2]] = (words[4], auth, priv)
        for line in lines('snmp-server host'):
            words = line.split()
            if len(words) < 4:
                continue
            if 'version' in words[:-1]:
                version = words[words.index('version') + 1]
                after = words[words.index('version') + 2:]
                level = after[0] if version == '3' and after and after[0] in ('auth', 'noauth', 'priv') else 'noauth'
            else:
                version, level = '1', 'noauth'
            hosts.append((words[2], version, level if version == '3' else 'community'))
        return communities, groups, users, hosts

    communities, groups, users, hosts = snmp()
    if not communities and not groups and not users and not hosts:
        pytest.skip('no SNMP communities, groups, users or hosts in the configuration: not applicable')
    failures = [f'SNMP community {name} (SNMPv1/v2c) has no HMAC authentication' for name in communities]
    failures += [f'SNMP group {name} uses SNMP{version}' for name, (version, _) in groups.items() if version != 'v3']
    failures += [f'SNMP group {name} has no authentication (noauth)' for name, (version, level) in groups.items()
                 if version == 'v3' and level == 'noauth']
    failures += [f"SNMP user {name} authenticates with {auth or 'nothing'}, SHA required"
                 for name, (_, auth, _) in users.items() if auth not in FIPS_AUTHENTICATION]
    failures += [f'SNMP host {host} uses SNMPv{version}' for host, version, _ in hosts if version != '3']
    failures += [f'SNMP host {host} has no authentication (noauth)' for host, version, level in hosts
                 if version == '3' and level == 'noauth']
    assert not failures, '; '.join(failures)
