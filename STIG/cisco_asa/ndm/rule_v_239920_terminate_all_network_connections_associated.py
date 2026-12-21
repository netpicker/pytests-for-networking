import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_239920_terminate_all_network_connections_associated',
    platform=['cisco_asa'],
)
def rule_v_239920_terminate_all_network_connections_associated(configuration):
    """V-239920 (CASA-ND-000690, CAT I): The Cisco ASA must be configured to terminate all network connections
    associated with a device management session at the end of the session, or the session must be terminated after
    five minutes of inactivity except to fulfill documented and validated mission requirements.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239920_terminate_all_network_connections_associated.ref

    Passes when `console timeout`, `ssh timeout` and, with `http server enable` (ASDM), `http server
    idle-timeout` are at most `IDLE_TIMEOUT_MAX` minutes. Defaults: a missing `ssh timeout` is 5 minutes,
    a missing `console timeout` (or 0) is no timeout, a missing `http server idle-timeout` is 20 minutes.
    """
    IDLE_TIMEOUT_MAX = 5  # minutes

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

    def minutes(prefix, default):
        found = lines(prefix)
        return int(found[0].split()[len(prefix.split())]) if found else default

    timeouts = {'console timeout': minutes('console timeout', 0), 'ssh timeout': minutes('ssh timeout', 5)}
    if lines('http server enable'):
        timeouts['http server idle-timeout'] = minutes('http server idle-timeout', 20)
    long = [f"{name} {value or 'none'}" for name, value in timeouts.items() if not 0 < value <= IDLE_TIMEOUT_MAX]
    assert not long, f"{', '.join(long)}: idle sessions must end after at most {IDLE_TIMEOUT_MAX} minutes"
