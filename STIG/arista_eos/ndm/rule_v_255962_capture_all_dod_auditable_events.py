import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255962_capture_all_dod_auditable_events',
    platform=['arista_eos'],
)
def rule_v_255962_capture_all_dod_auditable_events(configuration):
    """V-255962 (ARST-ND-000790, CAT II): The Arista network device must be configured to capture all DOD auditable
    events.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255962_capture_all_dod_auditable_events.ref

    Passes when the buffered log and the syslog servers (`logging buffered`, `logging trap`) keep severity
    notifications (5) or lower. Not shown in the running-config are the EOS defaults: buffered at debugging and
    trap at informational, which pass. `no logging on`, `no logging buffered` and `no logging trap` (or `logging
    trap disabled`) fail.
    """
    MIN_LEVEL = 5  # notifications; informational (6) and debugging (7) also pass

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

    levels = {'emergencies': 0, 'alerts': 1, 'critical': 2, 'errors': 3, 'warnings': 4, 'notifications': 5,
              'informational': 6, 'debugging': 7}
    failures = [line for line in ('no logging on', 'no logging buffered', 'no logging trap', 'logging trap disabled')
                if lines(line)]
    for target in ('buffered', 'trap'):
        for line in lines(f'logging {target}'):
            words = line.split()[2:]  # logging buffered [<size>] [<level>], logging trap [<level>]
            if words and words[-1] in levels:
                level = levels[words[-1]]
            elif words and words[-1].isdigit() and (target == 'trap' or len(words) == 2):
                level = int(words[-1])
            else:
                continue
            if level < MIN_LEVEL:
                failures.append(f'{line}: severity below notifications drops auditable events')
    assert not failures, '; '.join(failures)
