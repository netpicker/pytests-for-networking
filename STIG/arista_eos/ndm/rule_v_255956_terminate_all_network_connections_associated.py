import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_255956_terminate_all_network_connections_associated',
    platform=['arista_eos'],
)
def rule_v_255956_terminate_all_network_connections_associated(configuration):
    """V-255956 (ARST-ND-000490, CAT I): The Arista network device must terminate all network connections associated
    with a device management session at the end of the session, or the session must be terminated after 10 minutes
    of inactivity except to fulfill documented and validated mission requirements.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255956_terminate_all_network_connections_associated.ref

    Passes when `management console` and `management ssh` each have an `idle-timeout` of 1 to `IDLE_TIMEOUT_MAX`
    minutes. A missing idle-timeout (or 0) fails: EOS then has no idle timeout.
    """
    IDLE_TIMEOUT_MAX = 10  # minutes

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

    failures = []
    for section in ('management console', 'management ssh'):
        timeout = [line.split()[1] for _, children in commands(section) for line in lines('idle-timeout', children)]
        if not timeout or not timeout[0].isdigit() or int(timeout[0]) == 0:
            failures.append(f'{section} has no idle-timeout')
        elif int(timeout[0]) > IDLE_TIMEOUT_MAX:
            failures.append(f'{section} idle-timeout is {timeout[0]} minutes, at most {IDLE_TIMEOUT_MAX} allowed')
    assert not failures, '; '.join(failures)
