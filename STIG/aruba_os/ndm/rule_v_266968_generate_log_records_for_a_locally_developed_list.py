import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266968_generate_log_records_for_a_locally_developed_list',
    platform=['aruba_os'],
)
def rule_v_266968_generate_log_records_for_a_locally_developed_list(configuration):
    """V-266968 (ARBA-ND-000334, CAT II): AOS must generate log records for a locally developed list of auditable
    events.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266968_generate_log_records_for_a_locally_developed_list.ref

    Passes when at least one logging category has a level (`logging level <level> <category>` or `logging <category>
    level <level>`) and every category in `LOGGING_LEVELS` has its level.
    """
    LOGGING_LEVELS = {}  # organization-defined levels per category, e.g. {'security': 'debugging'}

    def aos(text):
        """The ArubaOS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `aaa password-policy mgmt` -> [['enable', []], ...].
        `!` closes a block, blank lines are left out and double quotes are removed. A banner is one line,
        `banner motd`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if line.startswith('!'):
                stack = [(-1, tree)]
                continue
            if not line:
                continue
            banner = re.match(r'banner (motd) (\S)(.*)', line)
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
            node = [line.replace('"', ''), []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = aos(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname', 'mgmt-user', 'controller-ip') for line, _ in tree):
        pytest.skip('no ArubaOS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    levels = {}
    for words in (line.split() for line in lines('logging')):
        if 'subcat' in words:
            continue
        if words[1:2] == ['level'] and len(words) > 3:  # logging level <level> <category>
            levels[words[3]] = words[2]
        elif words[2:3] == ['level'] and len(words) > 3:  # logging <category> level <level>
            levels[words[1]] = words[3]
    assert levels, 'no logging level is set for any category'
    for category, level in LOGGING_LEVELS.items():
        assert levels.get(category) == level, \
            f'logging level for {category} is {levels.get(category, "not set")}, must be {level}'
