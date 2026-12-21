import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_255963_use_an_authentication_server_to_authenticate_users',
    platform=['arista_eos'],
)
def rule_v_255963_use_an_authentication_server_to_authenticate_users(configuration):
    """V-255963 (ARST-ND-000810, CAT I): The network device must be configured to use an authentication server to
    authenticate users prior to granting administrative access.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255963_use_an_authentication_server_to_authenticate_users.ref

    Passes when `aaa authentication login default` names an AAA server group with servers (an `aaa group server`
    with `server` lines, or the built-in `radius` / `tacacs+` / `ldap` with server hosts). Local may stay in the
    list as the last resort (V-255953). Whether the servers are online is not checked.
    """

    def eos(text):
        """The EOS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `management ssh` -> [['idle-timeout 10', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner login`, with its text (up to
        `EOF`) as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            if line in ('banner login', 'banner motd'):
                body = []
                for following in lines:
                    if following.strip() == 'EOF':
                        break
                    body.append(following)
                tree.append([line, [['\n'.join(body).strip(), []]]])
                stack = [(-1, tree)]
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = eos(str(configuration or ''))
    if not any(line.split()[0] in ('hostname', 'interface', 'management', 'username', 'end') for line, _ in tree):
        pytest.skip('no EOS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def servers(group):
        """The servers of an AAA server group: the `server` lines of `aaa group server radius|tacacs+|ldap <group>`,
        or every `radius-server host` / `tacacs-server host` / `ldap server host` for the built-in groups."""
        builtin = {'radius': 'radius-server host', 'tacacs+': 'tacacs-server host', 'ldap': 'ldap server host'}
        if group in builtin:
            return {line.split()[len(builtin[group].split())] for line in lines(builtin[group])}
        found = set()
        for kind in ('radius', 'tacacs+', 'ldap'):
            for _, children in commands(f'aaa group server {kind} {group}'):
                found |= {line.split()[1] for line in lines('server', children)}
        return found

    def groups(command):
        """The server groups named after `group` in an `aaa ...` command line: `group TACACS local` -> ['TACACS']."""
        words = command.split()
        return [words[i + 1] for i, word in enumerate(words[:-1]) if word == 'group']

    login = lines('aaa authentication login default')
    assert login, 'no aaa authentication login default: logins use local accounts only'
    named = groups(login[0])
    assert named, f'{login[0]}: no authentication server group'
    assert any(servers(group) for group in named), \
        f"{login[0]}: server group {', '.join(named)} has no servers"
