import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_216544_use_at_least_two_authentication_servers',
    platform=['cisco_xr'],
)
def rule_v_216544_use_at_least_two_authentication_servers(configuration):
    """V-216544 (CISC-ND-001370, CAT I): The Cisco router must be configured to use at least two authentication servers
    for the purpose of authenticating users prior to granting administrative access.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216544_use_at_least_two_authentication_servers.ref

    Passes when the login list of `line console` and the vty lines (`login authentication`, else `default`) starts
    with a server group that has two or more servers.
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

    def login_list(children):
        """(name, methods) of the login authentication list a line uses: `login authentication <name>`, else
        `default`. methods is the `aaa authentication login <name>` method list, None when it is not configured
        (login then uses the local accounts)."""
        names = [line.split()[2] for line in lines('login authentication', children)]
        name = names[0] if names else 'default'
        found = lines(f'aaa authentication login {name}')
        return name, (found[0].split()[4:] if found else None)

    def group_servers(group):
        """The server addresses of AAA server group `group`: `tacacs+` and `radius` are the `tacacs-server host`
        and `radius-server host` servers, other names an `aaa group server` with `server` / `server-private` lines."""
        builtin = {'tacacs+': 'tacacs-server host', 'radius': 'radius-server host'}
        if group in builtin:
            return {line.split()[2] for line in lines(builtin[group])}
        servers = set()
        for protocol in ('tacacs+', 'radius'):
            for _, children in commands(f'aaa group server {protocol} {group}'):
                servers |= {line.split()[1] for line in lines('server', children) + lines('server-private', children)}
        return servers

    failures = []
    for where, children in management_lines():
        name, methods = login_list(children)
        if methods is None:
            failures.append(f'{where}: login list {name} is not configured, login uses the local accounts')
        elif methods[:1] != ['group'] or len(methods) < 2:
            failures.append(f"{where}: login list {name} does not start with a server group: '{' '.join(methods)}'")
        elif len(group_servers(methods[1])) < 2:
            failures.append(f'{where}: login list {name}: server group {methods[1]} has '
                            f'{len(group_servers(methods[1]))} server(s), two or more needed')
    assert not failures, '; '.join(failures)
