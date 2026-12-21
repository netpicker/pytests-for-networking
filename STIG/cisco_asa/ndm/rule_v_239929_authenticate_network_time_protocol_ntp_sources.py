import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239929_authenticate_network_time_protocol_ntp_sources',
    platform=['cisco_asa'],
)
def rule_v_239929_authenticate_network_time_protocol_ntp_sources(configuration):
    """V-239929 (CASA-ND-001080, CAT II): The Cisco ASA must be configured to authenticate Network Time Protocol (NTP)
    sources using authentication with FIPS-compliant algorithms.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239929_authenticate_network_time_protocol_ntp_sources.ref

    Passes when `ntp authenticate` is set and every `ntp server` uses a `key` that is an `ntp trusted-key`
    with an `ntp authentication-key` of an `ALGORITHMS` algorithm. Skips when no NTP server is configured.
    """
    ALGORITHMS = ('sha256', 'sha512', 'cmac')  # FIPS-compliant; MD5 and SHA-1 fail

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

    servers = lines('ntp server')
    if not servers:
        pytest.skip('no ntp server: NTP is not used')
    assert lines('ntp authenticate'), 'no ntp authenticate: NTP sources are not authenticated'
    trusted = {word for line in lines('ntp trusted-key') for word in line.split()[2:]}
    algorithms = {line.split()[2]: line.split()[3] for line in lines('ntp authentication-key') if len(line.split()) > 3}
    problems = []
    for line in servers:
        words = line.split()
        key = words[words.index('key') + 1] if 'key' in words[:-1] else None
        if key is None:
            problems.append(f"'{line}': no key")
        elif key not in trusted:
            problems.append(f"'{line}': key {key} is not an ntp trusted-key")
        elif algorithms.get(key) not in ALGORITHMS:
            problems.append(f"'{line}': key {key} uses {algorithms.get(key, 'no authentication-key')}, "
                            f"not {'/'.join(ALGORITHMS)}")
    assert not problems, '; '.join(problems)
