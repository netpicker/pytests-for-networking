import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220529_produce_audit_records_containing_information',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220529_produce_audit_records_containing_information(configuration):
    """V-220529 (CISC-ND-000290, CAT II): The Cisco switch must produce audit records containing information to
    establish where the events occurred.

    Cisco IOS XE Switch NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_220529_produce_audit_records_containing_information.ref

    Passes when every `deny` entry of the ACLs applied to interfaces (`ip access-group`, `ipv6 traffic-filter`) has
    `log-input`; standard ACLs only offer `log`, which passes. Skips when no interface ACL has a deny entry.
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

    defined = acls()
    applied = set()
    for line, children in commands('interface'):
        applied |= {words[2] for words in (entry.split() for entry in lines('ip access-group', children))
                    if len(words) > 2}
        applied |= {words[2] for words in (entry.split() for entry in lines('ipv6 traffic-filter', children))
                    if len(words) > 2}
    denies = [(name, defined[name][0], entry) for name in sorted(applied) if name in defined
              for entry in defined[name][1] if entry[0] == 'deny']
    if not denies:
        pytest.skip('no deny entries in interface ACLs: not applicable')
    needed = {'standard': 'log', 'extended': 'log-input', 'ipv6': 'log-input'}
    failures = [f"ACL {name}: '{' '.join(entry)}' has no {needed[kind]}" for name, kind, entry in denies
                if needed[kind] not in entry]
    assert not failures, '; '.join(failures)
