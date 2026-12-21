import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_255952_prohibit_the_use_of_all_unnecessary',
    platform=['arista_eos'],
)
def rule_v_255952_prohibit_the_use_of_all_unnecessary(configuration):
    """V-255952 (ARST-ND-000340, CAT I): The Arista network device must be configured to prohibit the use of all
    unnecessary and/or nonsecure functions, ports, protocols, and/or services.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255952_prohibit_the_use_of_all_unnecessary.ref

    Fails when Telnet (`management telnet`) or the HTTP(S) command API (`management api http-commands`) is enabled
    with `no shutdown`, in the default or any VRF. Both are off by default, and a disabled service is not shown in
    the running-config.
    """
    PROHIBITED = ('management telnet', 'management api http-commands')  # services that must stay shut down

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

    def walk(nodes):
        """Every line of `nodes` and the lines nested under them."""
        for line, children in nodes:
            yield line
            yield from walk(children)

    enabled = [service for service in PROHIBITED for _, children in commands(service)
               if 'no shutdown' in walk(children)]
    assert not enabled, f"nonsecure services enabled (no shutdown): {', '.join(sorted(set(enabled)))}"
