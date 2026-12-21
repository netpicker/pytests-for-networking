import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239937_generate_audit_records_showing_starting_and_ending',
    platform=['cisco_asa'],
)
def rule_v_239937_generate_audit_records_showing_starting_and_ending(configuration):
    """V-239937 (CASA-ND-001240, CAT II): The Cisco ASA must be configured to generate audit records showing starting
    and ending time for administrator access to the system.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239937_generate_audit_records_showing_starting_and_ending.ref

    Passes when `logging enable` is set and `logging buffered` or `logging trap` logs at informational
    or higher (a logging list passes when it is defined). Logon (605004/605005) and command (111008-111010)
    messages are informational or notification messages.
    `logging timestamp` must be set too.
    """
    LEVEL_MIN = 6  # informational; ASA levels: 0 emergencies ... 7 debugging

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

    def logs(command, minimum):
        """True when `logging buffered|trap <level>` logs `minimum` (0-7) or higher, or uses a defined logging list."""
        levels = {'emergencies': 0, 'alerts': 1, 'critical': 2, 'errors': 3, 'warnings': 4, 'notifications': 5,
                  'informational': 6, 'debugging': 7}
        value = command.split()[2] if len(command.split()) > 2 else ''
        level = int(value) if value.isdigit() else levels.get(value)
        if level is None:
            return bool(lines(f'logging list {value}'))
        return level >= minimum

    assert lines('logging enable'), 'no logging enable: the ASA generates no log records'
    destinations = lines('logging buffered') + lines('logging trap')
    assert destinations, 'no logging buffered or logging trap: log records are not kept'
    assert any(logs(command, LEVEL_MIN) for command in destinations), \
        f"{', '.join(destinations)}: logs below level {LEVEL_MIN} (informational), logon and command records are lost"
    assert lines('logging timestamp'), 'no logging timestamp: log records have no date and time'
