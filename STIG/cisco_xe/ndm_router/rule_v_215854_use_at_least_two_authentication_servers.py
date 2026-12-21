import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_215854_use_at_least_two_authentication_servers',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215854_use_at_least_two_authentication_servers(configuration):
    """V-215854 (CISC-ND-001370, CAT I): The Cisco router must be configured to use at least two  authentication servers
    for the purpose of authenticating users prior to granting administrative access.

    Cisco IOS XE Router NDM STIG V3R7 (01 Apr 2026).
    Check and fix text: rule_v_215854_use_at_least_two_authentication_servers.ref

    Passes with `aaa new-model` when the login list of `line con 0` and of every `line vty` range that accepts
    connections (`login authentication <list>`, else `default`) starts with a server group of two or more servers.
    When the HTTP(S) server is on, `ip http authentication aaa` and its login list must do the same. `local` after
    the server group (the account of last resort) is fine.
    """
    MIN_SERVERS = 2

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

    def http_enabled():
        """True when the HTTP or HTTPS server is on (`ip http server` / `ip http secure-server`)."""
        return bool(lines('ip http server') or lines('ip http secure-server'))

    def servers(group):
        """The servers of an AAA server group. The built-in groups `radius` and `tacacs+` hold every `radius server`
        / `tacacs server` block and `radius-server host` / `tacacs-server host`; a named `aaa group server` holds its
        `server name <name>` (defined servers only), `server <address>` and `server-private <address>` lines."""
        found = set()
        if group in ('radius', 'tacacs+'):
            kind = group.rstrip('+')
            found |= {line.split()[2] for line in lines(f'{kind} server') if len(line.split()) > 2}
            found |= {line.split()[2] for line in lines(f'{kind}-server host') if len(line.split()) > 2}
            return found
        defined = {line.split()[2] for kind in ('radius', 'tacacs') for line in lines(f'{kind} server')
                   if len(line.split()) > 2}
        for kind in ('radius', 'tacacs+', 'ldap'):
            for _, children in commands(f'aaa group server {kind} {group}'):
                for line in lines('server', children) + lines('server-private', children):
                    words = line.split()
                    if words[:2] == ['server', 'name']:
                        if len(words) > 2 and words[2] in defined:
                            found.add(words[2])
                    elif len(words) > 1 and words[1] not in ('name', 'auth-port', 'acct-port'):
                        found.add(words[1])
        return found

    def methods(kind, name):
        """The methods of `aaa authentication <kind> <name>`: ['group TACACS', 'local'], or None when not defined."""
        for line in lines(f'aaa authentication {kind} {name}'):
            words = line.split()[4:]
            found = []
            while words:
                word = words.pop(0)
                found.append(f'group {words.pop(0)}' if word == 'group' and words else word)
            return found
        return None

    def check(where, name):
        """Why the login list `name` used by `where` does not start with a group of MIN_SERVERS servers, or None."""
        found = methods('login', name)
        if not found:
            return f'{where}: aaa authentication login {name} is not defined'
        if not found[0].startswith('group '):
            return f"{where}: login list {name} starts with {found[0]}, not an AAA server group"
        group = found[0].split()[1]
        count = len(servers(group))
        if count < MIN_SERVERS:
            return f'{where}: server group {group} has {count} server(s), at least {MIN_SERVERS} required'
        return None

    assert lines('aaa new-model'), 'no aaa new-model: logins are not authenticated by AAA servers'
    failures = []
    for line, children in commands('line con') + vty_lines():
        named = [entry.split()[2] for entry in lines('login authentication', children) if len(entry.split()) > 2]
        failures.append(check(line, named[0] if named else 'default'))
    if http_enabled():
        http = [line.split() for line in lines('ip http authentication')]
        if not http or http[0][3:4] != ['aaa']:
            failures.append('the HTTP server does not authenticate with AAA (ip http authentication aaa)')
        else:
            words = http[0]
            named = 'default'
            if 'login-authentication' in words[:-1]:
                named = words[words.index('login-authentication') + 1]
            failures.append(check('ip http', named))
    failures = [failure for failure in failures if failure]
    assert not failures, '; '.join(failures)
