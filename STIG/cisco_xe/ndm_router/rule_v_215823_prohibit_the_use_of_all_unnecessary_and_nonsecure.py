import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_215823_prohibit_the_use_of_all_unnecessary_and_nonsecure',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_215823_prohibit_the_use_of_all_unnecessary_and_nonsecure(configuration):
    """V-215823 (CISC-ND-000470, CAT I): The Cisco router must be configured to prohibit the use of all unnecessary and
    nonsecure functions and services.

    Cisco IOS XE Router NDM STIG V3R5 (02 Jul 2025).
    Check and fix text: rule_v_215823_prohibit_the_use_of_all_unnecessary_and_nonsecure.ref

    Fails when a command in `PROHIBITED` is in the configuration (the STIG's list), or a `line vty` allows Telnet
    (`transport input telnet` or `all`). `service call-home` passes with `CALL_HOME_FOR_SMART_LICENSING`, for older
    devices that need it for Smart Licensing.
    """
    PROHIBITED = (
        'boot network', 'ip boot server', 'ip bootp server', 'ip dns server', 'ip identd', 'ip finger',
        'ip http server', 'ip rcmd rcp-enable', 'ip rcmd rsh-enable', 'service config', 'service finger',
        'service tcp-small-servers', 'service udp-small-servers', 'service pad', 'service call-home',
    )
    CALL_HOME_FOR_SMART_LICENSING = False  # True: service call-home is allowed (legacy Smart Licensing)

    def ios(text):
        """The IOS-XE configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line vty 0 4` -> [['exec-timeout 5 0', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner login`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            banner = re.match(r'banner (\S+) (\^C|\S)(.*)', line)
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
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = ios(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname') for line, _ in tree):
        pytest.skip('no IOS-XE running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    prohibited = [command for command in PROHIBITED
                  if not (command == 'service call-home' and CALL_HOME_FOR_SMART_LICENSING)]
    found = [line for command in prohibited for line in lines(command)]
    for line, children in commands('line vty'):
        found += [f'{line}: {entry}' for entry in lines('transport input', children)
                  if {'telnet', 'all'} & set(entry.split()[2:])]
    assert not found, f"unnecessary or nonsecure services enabled: {', '.join(found)}"
