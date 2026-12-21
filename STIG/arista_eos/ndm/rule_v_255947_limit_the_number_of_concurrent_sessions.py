import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255947_limit_the_number_of_concurrent_sessions',
    platform=['arista_eos'],
)
def rule_v_255947_limit_the_number_of_concurrent_sessions(configuration):
    """V-255947 (ARST-ND-000010, CAT II): The Arista network device must limit the number of concurrent sessions to
    an organization-defined number for each administrator account and/or administrator account type.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255947_limit_the_number_of_concurrent_sessions.ref

    Passes when `management ssh` has a `connection limit` (not shown in the running-config at the EOS default of
    50), at most `SESSION_LIMIT_MAX` when that is set.
    """
    SESSION_LIMIT_MAX = None  # organization-defined maximum; None only requires a connection limit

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

    ssh = [children for _, children in commands('management ssh')]
    limits = [int(line.split()[2]) for children in ssh for line in lines('connection limit', children)
              if line.split()[2:3] and line.split()[2].isdigit()]
    assert limits, 'management ssh has no connection limit: concurrent SSH sessions are not limited'
    if SESSION_LIMIT_MAX is not None:
        assert limits[0] <= SESSION_LIMIT_MAX, \
            f'management ssh connection limit is {limits[0]}, at most {SESSION_LIMIT_MAX} allowed'
