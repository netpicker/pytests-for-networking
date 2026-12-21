import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220484_produce_audit_records_containing_information',
    platform=['cisco_nxos'],
)
def rule_v_220484_produce_audit_records_containing_information(configuration):
    """V-220484 (CISC-ND-000290, CAT II): The Cisco switch must produce audit records containing information to
    establish where the events occurred.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220484_produce_audit_records_containing_information.ref

    Passes when every `deny` entry of the ACLs has `log` and Optimized ACL Logging is on (`logging ip access-list
    cache entries`). ACLs used by control-plane class maps (CoPP) are left out. Skips when no ACL has a deny entry.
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

    copp = {line.split()[-1] for _, children in commands('class-map type control-plane')
            for line in lines('match access-group name', children)}
    denies = [(name, entry) for name, entries in acls().items() if name not in copp
              for entry in entries if action(entry)[:1] == ['deny']]
    if not denies:
        pytest.skip('no ACL deny entries in the configuration: not applicable')
    failures = [f"ACL {name}: '{entry}' has no log" for name, entry in denies if 'log' not in entry.split()]
    if not lines('logging ip access-list cache entries'):
        failures.append('Optimized ACL Logging is not configured (logging ip access-list cache entries)')
    assert not failures, '; '.join(failures)
