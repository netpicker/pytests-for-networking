import ipaddress

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239901_enforce_approved_authorizations_for_controlling',
    platform=['cisco_asa'],
)
def rule_v_239901_enforce_approved_authorizations_for_controlling(configuration):
    """V-239901 (CASA-ND-000140, CAT II): The Cisco ASA must be configured to enforce approved authorizations for
    controlling the flow of management information within the Cisco ASA based on information flow control policies.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239901_enforce_approved_authorizations_for_controlling.ref

    Passes when `ssh` or `http` (ASDM) names the hosts or networks allowed to manage the ASA
    (`ssh 10.1.48.0 255.255.255.0 NDM_INTERFACE`) and none of them, nor `telnet`, allows any address
    (`0.0.0.0 0.0.0.0`, `::/0`). Whether the networks are the management network is not checked.
    """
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

    def network(line):
        """The network of a `ssh|http|telnet <address> <mask>|<address/prefix> <interface>` line, or None."""
        words = line.split()
        try:
            if '/' in words[1] or ':' in words[1]:
                return ipaddress.ip_network(words[1], strict=False)
            return ipaddress.ip_network(f'{words[1]}/{words[2]}', strict=False)
        except (IndexError, ValueError):
            return None

    access = [line for service in ('ssh', 'http', 'telnet') for line in lines(service) if network(line)]
    assert any(line.split()[0] in ('ssh', 'http') for line in access), \
        'no ssh <address> <mask> <interface>: management access is not restricted to management hosts'
    everyone = [line for line in access if network(line).prefixlen == 0]
    assert not everyone, f"management access from any address: {', '.join(everyone)}"
