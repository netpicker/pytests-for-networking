import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266911_enforce_the_limit_of_three_consecutive_invalid',
    platform=['aruba_os'],
)
def rule_v_266911_enforce_the_limit_of_three_consecutive_invalid(configuration):
    """V-266911 (ARBA-ND-000214, CAT II): AOS must be configured to enforce the limit of three consecutive invalid login
    attempts, after which time it must block any login attempt for 15 minutes.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266911_enforce_the_limit_of_three_consecutive_invalid.ref

    Passes when `aaa password-policy mgmt` is enabled with `password-lock-out` 1 to `MAX_ATTEMPTS` and `password-lock-
    out-time` of at least `LOCKOUT_MINUTES`. Without them ArubaOS doesn't lock out accounts.
    """
    MAX_ATTEMPTS = 3
    LOCKOUT_MINUTES = 15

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

    policy = commands('aaa password-policy mgmt')
    assert policy, 'no aaa password-policy mgmt: the management password policy is not configured'
    settings = policy[0][1]
    assert lines('enable', settings), 'aaa password-policy mgmt is not enabled (enable)'

    def value(setting):
        """The number set for `setting` in the policy; 0 (the default) when not set."""
        found = lines(setting, settings)
        return int(found[-1].split()[1]) if found else 0

    attempts = value('password-lock-out')
    assert 0 < attempts <= MAX_ATTEMPTS, \
        f'password-lock-out is {attempts or "not set"}, must lock out after at most {MAX_ATTEMPTS} attempts'
    minutes = value('password-lock-out-time')
    assert minutes >= LOCKOUT_MINUTES, f'password-lock-out-time is {minutes}, at least {LOCKOUT_MINUTES} minutes'
