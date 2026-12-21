import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266961_protect_against_known_types_of_denial_of_service',
    platform=['aruba_os'],
)
def rule_v_266961_protect_against_known_types_of_denial_of_service(configuration):
    """V-266961 (ARBA-ND-000315, CAT II): AOS must be configured to protect against known types of denial-of-service
    (DoS) attacks by employing organization-defined security safeguards.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266961_protect_against_known_types_of_denial_of_service.ref

    Passes when the global `firewall` settings enable at least one DoS safeguard (`SAFEGUARDS`: attack rates and
    spoofing protection), and every `REQUIRED` one. Whether they fit the organization's safeguards is not checked.
    """
    SAFEGUARDS = ('attack-rate', 'prohibit-ip-spoofing', 'prohibit-arp-spoofing', 'prohibit-rst-replay',
                  'deny-inter-user-bridging', 'cp-bandwidth-contract', 'drop-ip-fragments')
    REQUIRED = ()  # organization-defined safeguards that must all be set, e.g. ('attack-rate', 'prohibit-ip-spoofing')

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

    settings = []
    for line, children in commands('firewall'):
        if line == 'firewall':
            settings += [entry.split() for entry in lines('', children)]
        elif line.split()[1] != 'cp':
            settings.append(line.split()[1:])
    enabled = {words[0] for words in settings if words and words[0] in SAFEGUARDS}
    assert enabled, 'no firewall DoS safeguard is enabled (attack-rate, prohibit-ip-spoofing, ...)'
    missing = [safeguard for safeguard in REQUIRED if safeguard not in enabled]
    assert not missing, f'firewall DoS safeguard(s) not enabled: {", ".join(missing)}'
