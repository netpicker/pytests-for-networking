import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266903_limit_the_number_of_concurrent_sessions',
    platform=['aruba_os'],
)
def rule_v_266903_limit_the_number_of_concurrent_sessions(configuration):
    """V-266903 (ARBA-ND-000200, CAT II): AOS must limit the number of concurrent sessions to a maximum of three for
    each administrator account and/or administrator account type.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266903_limit_the_number_of_concurrent_sessions.ref

    Passes when every local `mgmt-user` has `max-concurrent-sessions` of at most `MAX_SESSIONS`. Without it ArubaOS
    doesn't limit the sessions of the account. Certificate and SSH key mappings (`mgmt-user webui-cacert`, `ssh-pubkey`)
    are not accounts.
    """
    MAX_SESSIONS = 3
    NOT_A_USER = ('ssh-pubkey', 'webui-cacert', 'localauth-disable')  # mgmt-user keywords, not local accounts

    def aos(text):
        """The ArubaOS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `aaa password-policy mgmt` -> [['enable', []], ...].
        `!` closes a block, blank lines are left out and double quotes are removed. A banner is one line,
        `banner motd`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if line.startswith('!'):
                stack = [(-1, tree)]
                continue
            if not line:
                continue
            banner = re.match(r'banner (motd) (\S)(.*)', line)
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
            node = [line.replace('"', ''), []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = aos(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname', 'mgmt-user', 'controller-ip') for line, _ in tree):
        pytest.skip('no ArubaOS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    users = [line.split() for line in lines('mgmt-user')
             if len(line.split()) > 2 and line.split()[1] not in NOT_A_USER]
    if not users:
        pytest.skip('no local mgmt-user account')
    for words in users:
        assert 'max-concurrent-sessions' in words, \
            f'mgmt-user {words[1]} has no max-concurrent-sessions (at most {MAX_SESSIONS})'
        limit = int(words[words.index('max-concurrent-sessions') + 1])
        assert 0 < limit <= MAX_SESSIONS, \
            f'mgmt-user {words[1]} max-concurrent-sessions is {limit}, at most {MAX_SESSIONS}'
