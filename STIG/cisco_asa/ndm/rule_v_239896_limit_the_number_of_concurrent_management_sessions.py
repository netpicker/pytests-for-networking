import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239896_limit_the_number_of_concurrent_management_sessions',
    platform=['cisco_asa'],
)
def rule_v_239896_limit_the_number_of_concurrent_management_sessions(configuration):
    """V-239896 (CASA-ND-000010, CAT II): The Cisco ASA must be configured to limit the number of concurrent management
    sessions to an organization-defined number.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239896_limit_the_number_of_concurrent_management_sessions.ref

    Passes when `quota management-session` is set (the ASA default of 5 is not shown), at most
    `SESSION_LIMIT_MAX` when that is set.
    """
    SESSION_LIMIT_MAX = None  # organization-defined maximum; None only requires a quota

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

    quota = lines('quota management-session')
    assert quota, 'no quota management-session: concurrent management sessions are not limited'
    limits = [int(word) for line in quota for word in line.split()[2:] if word.isdigit()]
    if SESSION_LIMIT_MAX is not None:
        assert limits and max(limits) <= SESSION_LIMIT_MAX, \
            f"'{quota[0]}': at most {SESSION_LIMIT_MAX} management sessions allowed"
