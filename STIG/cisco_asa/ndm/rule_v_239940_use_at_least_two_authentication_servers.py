import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_239940_use_at_least_two_authentication_servers',
    platform=['cisco_asa'],
)
def rule_v_239940_use_at_least_two_authentication_servers(configuration):
    """V-239940 (CASA-ND-001310, CAT I): The Cisco ASA must be configured to use at least two authentication servers to
    authenticate users prior to granting administrative access.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239940_use_at_least_two_authentication_servers.ref

    Passes when `aaa authentication ssh console` and `serial console` use an AAA server group
    (`aaa-server <group> (<interface>) host <address>`) with `SERVERS_MIN` or more servers. Whether the
    servers are online is not checked.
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

    def servers(group):
        """The addresses of the `aaa-server <group> [(<interface>)] host <address>` lines."""
        return {line.split()[line.split().index('host') + 1] for line in lines(f'aaa-server {group}')
                if 'host' in line.split()[:-1]}

    for method in ('ssh', 'serial'):
        auth = lines(f'aaa authentication {method} console')
        assert auth, f'no aaa authentication {method} console: {method} logins use no authentication server'
        group = auth[0].split()[4] if len(auth[0].split()) > 4 else 'LOCAL'
        assert group != 'LOCAL', f"'{auth[0]}': {method} logins use no authentication server"
        found = servers(group)
        assert len(found) >= SERVERS_MIN, \
            f"'{auth[0]}': server group {group} has {len(found)} servers, at least {SERVERS_MIN} required"
