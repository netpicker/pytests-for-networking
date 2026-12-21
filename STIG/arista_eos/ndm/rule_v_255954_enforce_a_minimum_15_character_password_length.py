import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255954_enforce_a_minimum_15_character_password_length',
    platform=['arista_eos'],
)
def rule_v_255954_enforce_a_minimum_15_character_password_length(configuration):
    """V-255954 (ARST-ND-000380, CAT II): The Arista network device must enforce a minimum 15-character password
    length.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255954_enforce_a_minimum_15_character_password_length.ref

    Passes when `management security` sets `password minimum length` to at least `MIN_LENGTH`.
    """
    MIN_LENGTH = 15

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

    length = [int(line.split()[3]) for _, children in commands('management security')
              for line in lines('password minimum length', children) if line.split()[3:4] and line.split()[3].isdigit()]
    assert length, 'management security has no password minimum length'
    assert length[0] >= MIN_LENGTH, f'password minimum length is {length[0]}, at least {MIN_LENGTH} required'
