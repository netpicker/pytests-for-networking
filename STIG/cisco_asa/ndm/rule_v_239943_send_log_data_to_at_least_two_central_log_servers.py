import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_239943_send_log_data_to_at_least_two_central_log_servers',
    platform=['cisco_asa'],
)
def rule_v_239943_send_log_data_to_at_least_two_central_log_servers(configuration):
    """V-239943 (CASA-ND-001410, CAT I): The Cisco ASA must be configured to send log data to at least two central log
    servers for the purpose of forwarding alerts to organization-defined personnel and/or the firewall
    administrator.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239943_send_log_data_to_at_least_two_central_log_servers.ref

    Passes when `logging enable` is set, `logging trap` sends messages to the syslog servers and
    `logging host` names `SERVERS_MIN` or more servers.
    """
    SERVERS_MIN = 2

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

    def hosts():
        """The addresses of the syslog servers: `logging host <interface> <address> ...`."""
        return sorted({line.split()[3] for line in lines('logging host') if len(line.split()) > 3})

    assert lines('logging enable'), 'no logging enable: the ASA generates no log records'
    assert lines('logging trap'), 'no logging trap: no messages are sent to the syslog servers'
    servers = hosts()
    assert len(servers) >= SERVERS_MIN, \
        f"logging host {', '.join(servers) or 'none'}: at least {SERVERS_MIN} syslog servers required"
