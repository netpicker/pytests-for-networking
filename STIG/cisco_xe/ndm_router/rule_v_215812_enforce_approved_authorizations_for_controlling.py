import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_215812_enforce_approved_authorizations_for_controlling',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215812_enforce_approved_authorizations_for_controlling(configuration):
    """V-215812 (CISC-ND-000140, CAT II): The Cisco router must be configured to enforce approved authorizations for
    controlling the flow of management information within the device based on control policies.

    Cisco IOS XE Router NDM STIG V3R7 (01 Apr 2026).
    Check and fix text: rule_v_215812_enforce_approved_authorizations_for_controlling.ref

    Passes when every `line vty` range that accepts connections has an inbound ACL (`access-class <acl> in` or `ipv6
    access-class <acl> in`), the ACL is defined and none of its `permit` entries has the source `any`. Whether the
    permitted hosts are the management network is not checked.
    """
    def ios(text):
        """The IOS-XE configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line vty 0 4` -> [['exec-timeout 5 0', []], ...].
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

    tree = ios(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname') for line, _ in tree):
        pytest.skip('no IOS-XE running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def vty_lines():
        """The [line, children] of the `line vty` ranges that accept connections (not `transport input none`)."""
        return [node for node in commands('line vty') if lines('transport input', node[1]) != ['transport input none']]

    def acls():
        """{name: (kind, [entry words, ...])} of the IPv4 and IPv6 ACLs; kind is standard, extended or ipv6.

        Named ACLs (`ip access-list standard|extended <name>`, `ipv6 access-list <name>`) and numbered ACLs
        (`access-list <number> ...`). Sequence numbers and remarks are left out.
        """
        found = {}
        for line, children in commands('ip access-list'):
            words = line.split()
            if len(words) > 3 and words[2] in ('standard', 'extended'):
                found[words[3]] = (words[2], [entry.split() for entry, _ in children])
        for line, children in commands('ipv6 access-list'):
            found[line.split()[2]] = ('ipv6', [entry.split() for entry, _ in children])
        for line in lines('access-list'):
            words = line.split()
            if len(words) > 2 and words[1].isdigit():
                number = int(words[1])
                kind = 'standard' if number < 100 or 1300 <= number < 2000 else 'extended'
                found.setdefault(words[1], (kind, []))[1].append(words[2:])
        for kind, entries in found.values():
            entries[:] = [entry[2:] if entry[0] == 'sequence' else entry[1:] if entry[0].isdigit() else entry
                          for entry in entries if entry]
            entries[:] = [entry for entry in entries if entry and entry[0] != 'remark']
        return found

    def source(kind, entry):
        """The source of an ACL entry: the word after permit (standard ACL) or after the protocol (extended, IPv6)."""
        position = 1 if kind == 'standard' else 2
        return entry[position] if len(entry) > position else None

    defined = acls()
    failures = []
    for line, children in vty_lines():
        applied = []
        for entry in lines('access-class', children) + lines('ipv6 access-class', children):
            words = entry.split()[1:] if entry.startswith('ipv6 ') else entry.split()
            if len(words) > 2 and words[2] == 'in':
                applied.append(words[1])
        if not applied:
            failures.append(f'{line} has no inbound access-class')
        for name in applied:
            if name not in defined:
                failures.append(f'{line}: ACL {name} is not defined')
                continue
            kind, entries = defined[name]
            failures += [f"{line}: ACL {name} permits any source: '{' '.join(entry)}'" for entry in entries
                         if entry[0] == 'permit' and source(kind, entry) == 'any']
    assert not failures, '; '.join(failures)
