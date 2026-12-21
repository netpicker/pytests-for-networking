import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266954_record_time_stamps_for_audit_records_that_can',
    platform=['aruba_os'],
)
def rule_v_266954_record_time_stamps_for_audit_records_that_can(configuration):
    """V-266954 (ARBA-ND-000299, CAT II): AOS must record time stamps for audit records that can be mapped to
    Coordinated Universal Time (UTC) or Greenwich Mean Time (GMT).

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266954_record_time_stamps_for_audit_records_that_can.ref

    ArubaOS keeps UTC by default. Passes without `clock timezone`, with a named zone (IANA name), or with a zone name
    and a valid UTC offset (`clock timezone EST -5 0`): log time stamps then map to UTC. With `TIMEZONES` set, the zone
    name must be one of them.
    """
    TIMEZONES = None  # organization-defined zone names, e.g. ('UTC', 'America/New_York'); None accepts any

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

    zones = [line.split()[2:] for line in lines('clock timezone')]
    if not zones:
        return
    zone = zones[-1]
    assert zone, 'clock timezone has no zone'
    if TIMEZONES is not None:
        assert zone[0] in TIMEZONES, f'clock timezone is {zone[0]}, must be one of {", ".join(TIMEZONES)}'
    if len(zone) > 1:
        assert re.fullmatch(r'[-+]?\d{1,2}', zone[1]) and -12 <= int(zone[1]) <= 14, \
            f'clock timezone {zone[0]} has no valid UTC offset: {zone[1]}'
