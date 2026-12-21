import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255950_display_the_standard_mandatory_dod_notice',
    platform=['arista_eos'],
)
def rule_v_255950_display_the_standard_mandatory_dod_notice(configuration):
    """V-255950 (ARST-ND-000130, CAT II): The Arista network device must display the Standard Mandatory DOD Notice
    and Consent Banner before granting access to the device.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255950_display_the_standard_mandatory_dod_notice.ref

    Passes when `banner login` (shown before login) contains the start of the DoD Notice and Consent Banner, or is
    the short banner for devices with a character limit. Only the start of the banner is compared.
    """
    BANNER = 'You are accessing a U.S. Government (USG) Information System (IS)'  # start of the DoD banner
    SHORT_BANNER = "I've read & consent to terms in IS user agreem't."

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

    banner = [children[0][0] for _, children in commands('banner login') if children[0][0]]
    assert banner, 'no banner login: the DoD Notice and Consent Banner is not shown before login'
    text = ' '.join(banner[0].split())
    assert BANNER in text or SHORT_BANNER in text, \
        f'banner login is not the DoD Notice and Consent Banner: {text[:80]}'
