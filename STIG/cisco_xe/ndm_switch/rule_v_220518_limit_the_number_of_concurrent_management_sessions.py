import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220518_limit_the_number_of_concurrent_management_sessions',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220518_limit_the_number_of_concurrent_management_sessions(configuration):
    """V-220518 (CISC-ND-000010, CAT II): The Cisco switch must be configured to limit the number of concurrent
    management sessions to an organization-defined number.

    Cisco IOS XE Switch NDM STIG V3R4 (02 Jul 2025).
    Check and fix text: rule_v_220518_limit_the_number_of_concurrent_management_sessions.ref

    Passes when vty sessions are limited: a `session-limit` on `line vty`, or vty ranges switched off with `transport
    input none`. With `SESSION_LIMIT_MAX` set, the number of usable vty lines (or the session-limit) must not exceed it.
    When the HTTP(S) server is on, `ip http max-connections` must be set (and not above `SESSION_LIMIT_MAX`).
    """
    SESSION_LIMIT_MAX = None  # organization-defined number of sessions; None only requires a limit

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

    def count(line):
        """The number of lines in a range: `line vty 0 4` -> 5, `line vty 5` -> 1."""
        numbers = [int(word) for word in line.split()[2:4] if word.isdigit()]
        return numbers[-1] - numbers[0] + 1 if numbers else 0

    failures = []
    limits = [int(line.split()[1]) for _, children in commands('line vty') for line in lines('session-limit', children)
              if line.split()[1:2] and line.split()[1].isdigit()]
    usable = sum(count(line) for line, _ in vty_lines())
    disabled = len(vty_lines()) < len(commands('line vty'))
    if not limits and not disabled:
        failures.append(f'vty sessions are not limited: {usable} vty lines accept connections, no session-limit and no '
                        'vty range with transport input none')
    elif SESSION_LIMIT_MAX is not None and min(limits + [usable]) > SESSION_LIMIT_MAX:
        sessions = min(limits + [usable])
        failures.append(f'{sessions} concurrent vty sessions possible, at most {SESSION_LIMIT_MAX} allowed')
    if http_enabled():
        http = [int(line.split()[3]) for line in lines('ip http max-connections') if len(line.split()) > 3]
        if not http:
            failures.append('the HTTP server is on without ip http max-connections')
        elif SESSION_LIMIT_MAX is not None and http[0] > SESSION_LIMIT_MAX:
            failures.append(f'ip http max-connections {http[0]}, at most {SESSION_LIMIT_MAX} allowed')
    assert not failures, '; '.join(failures)
