import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239927_authenticate_simple_network_management_protocol',
    platform=['cisco_asa'],
)
def rule_v_239927_authenticate_simple_network_management_protocol(configuration):
    """V-239927 (CASA-ND-001050, CAT II): The Cisco ASA must be configured to authenticate Simple Network Management
    Protocol (SNMP) messages using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC).

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239927_authenticate_simple_network_management_protocol.ref

    Fails on SNMPv1/v2c (`snmp-server community`, hosts without `version 3`), `snmp-server group` without
    `auth` or `priv` and `snmp-server user` without `auth` `FIPS_AUTHENTICATION`. Skips when SNMP is not
    used.
    """
    FIPS_AUTHENTICATION = ('sha', 'sha224', 'sha256', 'sha384')

    def asa(text):
        """The ASA configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `aaa-server GROUP (inside) host 10.1.48.10` ->
        [['key *****', []]]. Comments (`!`), `:` header lines and blank lines are left out.
        """
        tree = []
        stack = [(-1, tree)]
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(('!', ':')):
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = asa(str(configuration or ''))
    if not any(line.startswith(('ASA Version', 'hostname')) for line, _ in tree):
        pytest.skip('no ASA running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def snmp():
        """The SNMP lines: (communities, hosts, groups, users). Skips when SNMP is not used."""
        communities = lines('snmp-server community')
        hosts = lines('snmp-server host')
        groups = lines('snmp-server group')
        users = lines('snmp-server user')
        if not (communities or hosts or groups or users):
            pytest.skip('SNMP is not used: no snmp-server community, host, group or user')
        return communities, hosts, groups, users

    communities, hosts, groups, users = snmp()
    problems = [f"'{line.split()[0]} {line.split()[1]} *****': SNMPv1/v2c community" for line in communities]
    problems += [f"'{line}': not SNMPv3" for line in hosts if 'version 3' not in line]
    problems += [f"'{line}': not SNMPv3" for line in users if line.split()[4:5] != ['v3']]
    problems += [f"'{line}': no authentication" for line in groups
                 if line.split()[3:5] not in (['v3', 'auth'], ['v3', 'priv'])]
    for line in users:
        words = line.split()
        algorithm = words[words.index('auth') + 1] if 'auth' in words[:-1] else None
        if line.split()[4:5] == ['v3'] and algorithm not in FIPS_AUTHENTICATION:
            problems.append(f"snmp-server user {words[2]}: authentication {algorithm or 'none'}, not "
                            f"{'/'.join(FIPS_AUTHENTICATION)}")
    assert users or not hosts, 'SNMP hosts but no snmp-server user: SNMP messages are not authenticated'
    assert not problems, '; '.join(problems)
