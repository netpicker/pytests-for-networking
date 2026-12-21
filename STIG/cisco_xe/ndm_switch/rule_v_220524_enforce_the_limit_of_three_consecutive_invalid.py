import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220524_enforce_the_limit_of_three_consecutive_invalid',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220524_enforce_the_limit_of_three_consecutive_invalid(configuration):
    """V-220524 (CISC-ND-000150, CAT II): The Cisco switch must be configured to enforce the limit of three consecutive
    invalid logon attempts, after which time it must lock out the user account from accessing the device for 15 minutes.

    Cisco IOS XE Switch NDM STIG V3R4 (02 Jul 2025).
    Check and fix text: rule_v_220524_enforce_the_limit_of_three_consecutive_invalid.ref

    Passes with `login block-for <seconds> attempts <n> within <seconds>` that blocks logins for at least
    `BLOCK_FOR_MIN` seconds after at most `MAX_ATTEMPTS` failed attempts.
    """
    MAX_ATTEMPTS = 3
    BLOCK_FOR_MIN = 900  # seconds, 15 minutes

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

    found = [line.split() for line in lines('login block-for')]
    assert found, 'no login block-for: logins are not blocked after failed attempts'
    words = found[0]
    block_for = int(words[2]) if words[2:3] and words[2].isdigit() else 0
    attempts = int(words[words.index('attempts') + 1]) if 'attempts' in words[:-1] else 0
    failures = []
    if not 0 < attempts <= MAX_ATTEMPTS:
        failures.append(f'login block-for after {attempts} attempts, at most {MAX_ATTEMPTS} allowed')
    if block_for < BLOCK_FOR_MIN:
        failures.append(f'login block-for {block_for} seconds, at least {BLOCK_FOR_MIN} required')
    assert not failures, '; '.join(failures)
