import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216528_produce_audit_records_containing_information',
    platform=['cisco_xr'],
)
def rule_v_216528_produce_audit_records_containing_information(configuration):
    """V-216528 (CISC-ND-000290, CAT II): The Cisco router must produce audit records containing information to
    establish where the events occurred.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216528_produce_audit_records_containing_information.ref

    Passes when every `deny` entry of the ACLs applied to interfaces (`ipv4 access-group` / `ipv6 access-group`)
    has `log-input`. Skips when no interface ACL has a deny entry.
    """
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

    def acls():
        """{name: [entry, ...]} of the `ipv4 access-list` and `ipv6 access-list` definitions (remarks left out)."""
        found = {}
        for family in ('ipv4', 'ipv6'):
            for line, children in commands(f'{family} access-list'):
                found[line.split()[2]] = [entry for entry, _ in children if 'remark' not in entry.split()[:2]]
        return found

    def action(entry):
        """The words of an ACL entry without its sequence number: ['permit', 'ipv4', '10.1.48.0', ...]."""
        words = entry.split()
        return words[1:] if words[0].isdigit() else words

    bound = []
    for _, children in commands('interface'):
        for family in ('ipv4', 'ipv6'):
            bound += [line.split()[2] for line in lines(f'{family} access-group', children)]
    defined = acls()
    denies = [(name, entry) for name in dict.fromkeys(bound) for entry in defined.get(name, [])
              if action(entry)[:1] == ['deny']]
    if not denies:
        pytest.skip('no ACL with deny entries is applied to an interface (not applicable)')
    failures = [f"ACL {name}: '{entry}' has no log-input" for name, entry in denies if 'log-input' not in entry.split()]
    assert not failures, '; '.join(failures)
