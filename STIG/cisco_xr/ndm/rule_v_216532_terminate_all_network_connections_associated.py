import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_216532_terminate_all_network_connections_associated',
    platform=['cisco_xr'],
)
def rule_v_216532_terminate_all_network_connections_associated(configuration):
    """V-216532 (CISC-ND-000720, CAT I): The Cisco router must be configured to terminate all network connections
    associated with device management after five minutes of inactivity.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216532_terminate_all_network_connections_associated.ref

    Passes when `line console` and the vty lines (`line default` or the `line template` a `vty-pool` uses) have an
    `exec-timeout` of at most `IDLE_TIMEOUT_MAX` minutes. A missing `exec-timeout` is the IOS XR default of 10
    minutes and fails, as does `exec-timeout 0 0` (no timeout).
    """
    IDLE_TIMEOUT_MAX = 5  # minutes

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

    failures = []
    for where, children in management_lines():
        timeouts = lines('exec-timeout', children)
        if not timeouts:
            failures.append(f'{where}: no exec-timeout (IOS XR default 10 minutes)')
            continue
        words = timeouts[0].split()
        seconds = int(words[1]) * 60 + (int(words[2]) if len(words) > 2 else 0)
        if seconds == 0:
            failures.append(f"{where}: '{timeouts[0]}' never times out")
        elif seconds > IDLE_TIMEOUT_MAX * 60:
            failures.append(f"{where}: '{timeouts[0]}' is more than {IDLE_TIMEOUT_MAX} minutes")
    assert not failures, '; '.join(failures)
