import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220496_allocate_audit_record_storage_capacity',
    platform=['cisco_nxos'],
)
def rule_v_220496_allocate_audit_record_storage_capacity(configuration):
    """V-220496 (CISC-ND-000980, CAT II): The Cisco switch must be configured to allocate audit record storage
    capacity in accordance with organization-defined audit record storage requirements.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220496_allocate_audit_record_storage_capacity.ref

    Passes when a `logging logfile` has a `size` (at least `LOGFILE_SIZE_MIN` when that is set).
    """
    LOGFILE_SIZE_MIN = None  # bytes, organization-defined; None only requires a size

    def nxos(text):
        """The NX-OS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line vty` -> [['exec-timeout 5', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner motd`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            banner = re.match(r'banner (\S+) (\S)(.*)', line)
            if banner:
                kind, delimiter, body = banner.groups()
                while delimiter not in body:
                    following = next(lines, None)
                    if following is None:
                        break
                    body += '\n' + following
                tree.append([f'banner {kind}', [[body.split(delimiter, 1)[0].strip(), []]]])
                stack = [(-1, tree)]
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = nxos(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname', 'switchname', 'feature') for line, _ in tree):
        pytest.skip('no NX-OS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    logfiles = lines('logging logfile')
    assert logfiles, 'no logging logfile: no local audit record storage allocated'
    sizes = [int(line.split()[line.split().index('size') + 1]) for line in logfiles
             if 'size' in line.split()[:-1]]
    assert sizes, f"'{logfiles[0]}' has no size: audit record storage is not allocated"
    if LOGFILE_SIZE_MIN is not None:
        assert max(sizes) >= LOGFILE_SIZE_MIN, \
            f'logging logfile size is {max(sizes)}, at least {LOGFILE_SIZE_MIN} required'
