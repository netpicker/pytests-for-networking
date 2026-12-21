import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216533_allocate_audit_record_storage_capacity',
    platform=['cisco_xr'],
)
def rule_v_216533_allocate_audit_record_storage_capacity(configuration):
    """V-216533 (CISC-ND-000980, CAT II): The Cisco router must be configured to allocate audit record storage capacity
    in accordance with organization-defined audit record storage requirements.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216533_allocate_audit_record_storage_capacity.ref

    Passes when `logging buffered <size>` sets the buffer size and `logging archive` has a `device` and an
    `archive-size`, at least `BUFFER_SIZE_MIN` and `ARCHIVE_SIZE_MIN` when those are set.
    """
    BUFFER_SIZE_MIN = None  # organization-defined logging buffer size in bytes; None only requires a size
    ARCHIVE_SIZE_MIN = None  # organization-defined archive size in MB; None only requires a size

    def iosxr(text):
        """The IOS XR configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line default` -> [['exec-timeout 5 0', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner login`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            banner = re.match(r'banner (\S+) (\^C|\S)(.*)', line)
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

    text = str(configuration or '')
    tree = iosxr(text)
    if '!! IOS XR Configuration' not in text and not any(line.split()[0] == 'hostname' for line, _ in tree):
        pytest.skip('no IOS XR running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    failures = []
    sizes = [int(line.split()[2]) for line in lines('logging buffered') if ''.join(line.split()[2:3]).isdigit()]
    if not sizes:
        failures.append('no logging buffered <size>')
    elif BUFFER_SIZE_MIN is not None and sizes[-1] < BUFFER_SIZE_MIN:
        failures.append(f'logging buffered {sizes[-1]} is less than {BUFFER_SIZE_MIN} bytes')
    archive = [child for _, children in commands('logging archive') for child in children]
    archive_sizes = [int(line.split()[1]) for line in lines('archive-size', archive)]
    if not commands('logging archive'):
        failures.append('no logging archive')
    else:
        if not lines('device', archive):
            failures.append('logging archive has no device')
        if not archive_sizes:
            failures.append('logging archive has no archive-size')
        elif ARCHIVE_SIZE_MIN is not None and archive_sizes[0] < ARCHIVE_SIZE_MIN:
            failures.append(f'logging archive archive-size {archive_sizes[0]} is less than {ARCHIVE_SIZE_MIN} MB')
    assert not failures, '; '.join(failures)
