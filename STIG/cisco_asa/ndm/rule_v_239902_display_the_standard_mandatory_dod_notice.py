import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239902_display_the_standard_mandatory_dod_notice',
    platform=['cisco_asa'],
)
def rule_v_239902_display_the_standard_mandatory_dod_notice(configuration):
    """V-239902 (CASA-ND-000160, CAT II): The Cisco ASA must be configured to display the Standard Mandatory DoD Notice
    and Consent Banner before granting access to the device.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239902_display_the_standard_mandatory_dod_notice.ref

    Passes when `banner login` contains the start of the DoD Notice and Consent Banner. Only the start of
    the banner is compared.
    """
    BANNER = 'You are accessing a U.S. Government (USG) Information System (IS)'  # start of the DoD banner

    def asa(text):
        """The ASA configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `aaa-server GROUP (inside) host 10.1.48.10` ->
        [['key *****', []]]. Comments (`!`), `:` header lines and blank lines are left out.
        """
        tree = []
        stack = [(-1, tree)]
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(('!', ':')):
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = asa(str(configuration or ''))
    if not any(line.startswith(('ASA Version', 'hostname')) for line, _ in tree):
        pytest.skip('no ASA running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    banner = [line.split(None, 2)[2] if len(line.split()) > 2 else '' for line in lines('banner login')]
    assert banner, 'no banner login: the DoD Notice and Consent Banner is not shown before login'
    text = ' '.join(' '.join(banner).split())
    assert BANNER in text, f'banner login is not the DoD Notice and Consent Banner: {text[:80]}'
