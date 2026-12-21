import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220479_enforce_approved_authorizations_for_controlling',
    platform=['cisco_nxos'],
)
def rule_v_220479_enforce_approved_authorizations_for_controlling(configuration):
    """V-220479 (CISC-ND-000140, CAT II): The Cisco switch must be configured to enforce approved authorizations for
    controlling the flow of management information within the device based on control policies.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220479_enforce_approved_authorizations_for_controlling.ref

    Passes when an inbound ACL restricts management access: `access-class <acl> in` (or `ipv6 access-class`) on
    `line vty`, or `ip access-group <acl> in` (or `ipv6 traffic-filter`) on `interface mgmt0`. Every such ACL must
    be defined, and none of its `permit` entries may have the source `any`.
    """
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

    def acls():
        """{name: [entry, ...]} of the `ip access-list` and `ipv6 access-list` definitions (remarks left out)."""
        found = {}
        for family in ('ip', 'ipv6'):
            for line, children in commands(f'{family} access-list'):
                found[line.split()[2]] = [entry for entry, _ in children if 'remark' not in entry.split()[:2]]
        return found

    def action(entry):
        """The words of an ACL entry without its sequence number: ['permit', 'ip', '10.1.48.0/24', 'any']."""
        words = entry.split()
        return words[1:] if words[0].isdigit() else words

    applied = []
    for _, children in commands('line vty'):
        applied += [('line vty', line.split()[-2]) for prefix in ('access-class', 'ipv6 access-class')
                    for line in lines(prefix, children) if line.endswith(' in')]
    for _, children in commands('interface mgmt0'):
        applied += [('interface mgmt0', line.split()[-2]) for prefix in ('ip access-group', 'ipv6 traffic-filter')
                    for line in lines(prefix, children) if line.endswith(' in')]
    assert applied, 'no inbound ACL on line vty (access-class) or interface mgmt0 (ip access-group)'
    defined = acls()
    failures = []
    for where, name in applied:
        if name not in defined:
            failures.append(f'{where}: ACL {name} is not defined')
            continue
        failures += [f"{where}: ACL {name} permits any source: '{entry}'" for entry in defined[name]
                     if action(entry)[:1] == ['permit'] and action(entry)[2:3] == ['any']]
    assert not failures, '; '.join(failures)
