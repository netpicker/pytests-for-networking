import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255951_audit_all_administrator_activity',
    platform=['arista_eos'],
)
def rule_v_255951_audit_all_administrator_activity(configuration):
    """V-255951 (ARST-ND-000150, CAT II): The Arista network device must be configured to audit all administrator
    activity.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255951_audit_all_administrator_activity.ref

    Passes when successful and failed logins are logged (`aaa authentication policy on-success log` and
    `on-failure log`) and `aaa accounting exec default`, `aaa accounting system default` and `aaa accounting
    commands all default` record start-stop (or stop-only) to at least one method (`logging` or a server group).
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

    failures = [f'no aaa authentication policy {event} log' for event in ('on-success', 'on-failure')
                if not lines(f'aaa authentication policy {event} log')]
    for kind in ('exec', 'system', 'commands all'):
        accounting = [line for line in lines(f'aaa accounting {kind} default')
                      if {'start-stop', 'stop-only'} & set(line.split())
                      and {'logging', 'group'} & set(line.split())]
        if not accounting:
            failures.append(f'no aaa accounting {kind} default start-stop with logging or a server group')
    assert not failures, '; '.join(failures)
