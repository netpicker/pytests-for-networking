import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239922_allocate_audit_record_storage_capacity',
    platform=['cisco_asa'],
)
def rule_v_239922_allocate_audit_record_storage_capacity(configuration):
    """V-239922 (CASA-ND-000920, CAT II): The Cisco ASA must be configured to allocate audit record storage capacity in
    accordance with organization-defined audit record storage requirements.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239922_allocate_audit_record_storage_capacity.ref

    Passes when `logging flash-maximum-allocation` and `logging flash-minimum-free` are set, the
    allocation at least `FLASH_ALLOCATION_MIN` KB when that is set.
    """
    FLASH_ALLOCATION_MIN = None  # organization-defined KB; None only requires an allocation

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

    allocation = lines('logging flash-maximum-allocation')
    assert allocation, 'no logging flash-maximum-allocation: no audit record storage is allocated'
    assert lines('logging flash-minimum-free'), 'no logging flash-minimum-free: no free flash is kept for audit records'
    if FLASH_ALLOCATION_MIN is not None:
        size = int(allocation[0].split()[2])
        assert size >= FLASH_ALLOCATION_MIN, \
            f'logging flash-maximum-allocation is {size} KB, at least {FLASH_ALLOCATION_MIN} KB required'
