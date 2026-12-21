import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255949_enforce_the_limit_of_three_consecutive_invalid',
    platform=['arista_eos'],
)
def rule_v_255949_enforce_the_limit_of_three_consecutive_invalid(configuration):
    """V-255949 (ARST-ND-000120, CAT II): The Arista network device must be configured to enforce the limit of three
    consecutive invalid logon attempts, after which time it must block any login attempt for 15 minutes.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255949_enforce_the_limit_of_three_consecutive_invalid.ref

    Passes when `aaa authentication policy lockout failure <n> ... duration <seconds>` locks an account after at
    most `MAX_ATTEMPTS` failures for at least `LOCKOUT_SECONDS`.
    """
    MAX_ATTEMPTS = 3
    LOCKOUT_SECONDS = 900  # 15 minutes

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

    policy = lines('aaa authentication policy lockout')
    assert policy, 'no aaa authentication policy lockout: invalid logon attempts do not lock the account'
    failure = re.search(r'\bfailure (\d+)', policy[0])
    duration = re.search(r'\bduration (\d+)', policy[0])
    failures = []
    if not failure or int(failure.group(1)) > MAX_ATTEMPTS:
        failures.append(f"lockout after {failure.group(1) if failure else '?'} failures, at most {MAX_ATTEMPTS} "
                        'allowed')
    if not duration or int(duration.group(1)) < LOCKOUT_SECONDS:
        failures.append(f"lockout duration {duration.group(1) if duration else 'not set'}, at least "
                        f'{LOCKOUT_SECONDS} seconds required')
    assert not failures, f"{policy[0]}: {'; '.join(failures)}"
