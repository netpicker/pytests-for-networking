import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_239911_prohibit_the_use_of_all_unnecessary_and_or_non',
    platform=['cisco_asa'],
)
def rule_v_239911_prohibit_the_use_of_all_unnecessary_and_or_non(configuration):
    """V-239911 (CASA-ND-000430, CAT I): The Cisco ASA must be configured to prohibit the use of all unnecessary and/or
    non-secure functions, ports, protocols, and/or services.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239911_prohibit_the_use_of_all_unnecessary_and_or_non.ref

    Fails on `telnet <address> <mask> <interface>` (Telnet management access) and `ssh version 1`, and on
    `http server enable` (ASDM) unless `ASDM_ALLOWED`.
    """
    ASDM_ALLOWED = True  # http server enable (ASDM over HTTPS) passes; False when ASDM is not used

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

    telnet = [line for line in lines('telnet') if len(line.split()) > 3]
    assert not telnet, f"Telnet management access is enabled: {', '.join(telnet)}"
    assert not lines('ssh version 1'), 'ssh version 1: SSHv1 is enabled'
    if not ASDM_ALLOWED:
        assert not lines('http server enable'), 'http server enable: ASDM (HTTPS management) is enabled'
