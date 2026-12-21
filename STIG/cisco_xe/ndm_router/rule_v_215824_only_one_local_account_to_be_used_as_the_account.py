import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_215824_only_one_local_account_to_be_used_as_the_account',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215824_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-215824 (CISC-ND-000490, CAT II): The Cisco router must be configured with only one local account to be used as
    the account of last resort in the event the authentication server is unavailable.

    Cisco IOS XE Router NDM STIG V3R5 (02 Jul 2025).
    Check and fix text: rule_v_215824_only_one_local_account_to_be_used_as_the_account.ref

    Passes with exactly one local account (`username`) that uses a password policy (`common-criteria-policy`) and an
    `aaa authentication login` list that tries a server group before `local`. The account's privilege level is not
    checked.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the one local account allowed; None accepts any one account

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

    users = {}
    for line in lines('username'):
        words = line.split()
        if len(words) > 1:
            users.setdefault(words[1], []).extend(words[2:])
    failures = []
    if len(users) != 1:
        failures.append(f"{len(users)} local accounts, only one allowed: {', '.join(sorted(users)) or 'none'}")
    else:
        name, words = next(iter(users.items()))
        if ACCOUNT_OF_LAST_RESORT and name != ACCOUNT_OF_LAST_RESORT:
            failures.append(f'local account {name} is not the account of last resort {ACCOUNT_OF_LAST_RESORT}')
        if 'common-criteria-policy' not in words:
            failures.append(f'local account {name} has no common-criteria-policy (password policy)')
    lists = [methods('login', line.split()[3]) for line in lines('aaa authentication login') if len(line.split()) > 3]
    last_resort = [found for found in lists if found and found[0].startswith('group ')
                   and {'local', 'local-case'} & set(found)]
    if not lines('aaa new-model') or not last_resort:
        failures.append('no aaa authentication login list uses an AAA server group before local: the local account is '
                        'not a last resort')
    assert not failures, '; '.join(failures)
