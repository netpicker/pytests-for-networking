import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255953_only_one_local_account_to_be_used_as_the_account',
    platform=['arista_eos'],
)
def rule_v_255953_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-255953 (ARST-ND-000350, CAT II): The Arista network device must be configured with only one local account
    to be used as the account of last resort in the event the authentication server is unavailable.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255953_only_one_local_account_to_be_used_as_the_account.ref

    Passes when there is exactly one `username` (the account of last resort, `ACCOUNT_OF_LAST_RESORT` when set),
    it is not the default `admin` account, and login authentication (`aaa authentication login default`) uses an
    AAA server group with servers, so the local account is only a last resort.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the one local account allowed; None accepts any one account other than admin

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

    accounts = sorted({line.split()[1] for line in lines('username') if len(line.split()) > 1})
    failures = []
    if len(accounts) != 1:
        failures.append(f"{len(accounts)} local accounts, only one allowed: {', '.join(accounts) or 'none'}")
    elif ACCOUNT_OF_LAST_RESORT and accounts[0] != ACCOUNT_OF_LAST_RESORT:
        failures.append(f'local account {accounts[0]} is not the account of last resort {ACCOUNT_OF_LAST_RESORT}')
    if 'admin' in accounts:
        failures.append('the default admin account exists')
    login = lines('aaa authentication login default')
    if not login or not any(servers(group) for group in groups(login[0])):
        failures.append('login authentication does not use an AAA server group: the local account is not a last resort')
    assert not failures, '; '.join(failures)
