import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216523_enforce_approved_authorizations_for_controlling',
    platform=['cisco_xr'],
)
def rule_v_216523_enforce_approved_authorizations_for_controlling(configuration):
    """V-216523 (CISC-ND-000140, CAT II): The Cisco router must be configured to enforce approved authorizations for
    controlling the flow of management information within the device based on control policies.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216523_enforce_approved_authorizations_for_controlling.ref

    Passes when an inbound ACL restricts management access: `access-class ingress <acl>` on the vty line template
    (`line default` or the `line template` a `vty-pool` uses), or `ssh server ipv4|ipv6 access-list <acl>`. Every
    such ACL must be defined, and none of its `permit` entries may have the source `any`.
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

    def management_lines(console=True):
        """[(name, children)] of the lines used for management: `line console`, and for the vty lines the line
        templates the `vty-pool`s use (`line default` without a `vty-pool` or `line-template`). A line that is not
        configured has no children, so its defaults apply."""
        names = ['console'] if console else []
        pools = lines('vty-pool')
        if not pools:
            names.append('default')
        for line in pools:
            words = line.split()
            names.append(words[words.index('line-template') + 1] if 'line-template' in words[:-1] else 'default')
        found = []
        for name in dict.fromkeys(names):
            prefix = f'line {name}' if name in ('console', 'default') else f'line template {name}'
            found.append((prefix, [child for _, children in commands(prefix) for child in children]))
        return found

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

    applied = []
    for where, children in management_lines(console=False):
        for line in lines('access-class', children):
            words = line.split()
            if words[1:2] == ['ingress']:
                applied.append((where, words[2]))
            elif words[-1] == 'in':
                applied.append((where, words[1]))
    for family in ('ipv4', 'ipv6'):
        applied += [(f'ssh server {family}', line.split()[4]) for line in lines(f'ssh server {family} access-list')]
    assert applied, 'no inbound ACL on the vty lines (access-class ingress) or the SSH server (ssh server access-list)'
    defined = acls()
    failures = []
    for where, name in applied:
        if name not in defined:
            failures.append(f'{where}: ACL {name} is not defined')
            continue
        failures += [f"{where}: ACL {name} permits any source: '{entry}'" for entry in defined[name]
                     if action(entry)[:1] == ['permit'] and action(entry)[2:3] == ['any']]
    assert not failures, '; '.join(failures)
