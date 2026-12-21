import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239914_enforce_a_minimum_15_character_password_length',
    platform=['cisco_asa'],
)
def rule_v_239914_enforce_a_minimum_15_character_password_length(configuration):
    """V-239914 (CASA-ND-000490, CAT II): The Cisco ASA must be configured to enforce a minimum 15-character password
    length.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239914_enforce_a_minimum_15_character_password_length.ref

    Passes when `password-policy minimum-length` is 15 or more (`MIN_LENGTH`).
    """
    MIN_LENGTH = 15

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

    policy = lines('password-policy minimum-length')
    assert policy, 'no password-policy minimum-length: a minimum password length is not enforced'
    value = int(policy[0].split()[2])
    assert value >= MIN_LENGTH, f"password-policy minimum-length is {value}, at least {MIN_LENGTH} required"
