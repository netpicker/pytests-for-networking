import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_260464_protect_against_known_types_of_denial_of_service',
    platform=['cisco_nxos'],
)
def rule_v_260464_protect_against_known_types_of_denial_of_service(configuration):
    """V-260464 (CISC-ND-001220, CAT II): The Cisco switch must be configured to protect against known types of
    denial-of-service (DoS) attacks by employing organization-defined security safeguards.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_260464_protect_against_known_types_of_denial_of_service.ref

    Passes when Control Plane Policing is on: `control-plane` has `service-policy input` with a defined `policy-map
    type control-plane` that polices, or a `copp profile` is set. Whether the policy fits the organization's
    safeguards is not checked.
    """
    def nxos(text):
        """The NX-OS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `line vty` -> [['exec-timeout 5', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner motd`, with its text as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            banner = re.match(r'banner (\S+) (\S)(.*)', line)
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

    tree = nxos(str(configuration or ''))
    if not any(line.split()[0] in ('version', 'hostname', 'switchname', 'feature') for line, _ in tree):
        pytest.skip('no NX-OS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    policies = {line.split()[-1]: children for line, children in commands('policy-map type control-plane')}
    applied = [line.split()[-1] for _, children in commands('control-plane')
               for line in lines('service-policy input', children)]
    policing = [name for name in applied
                if any(lines('police', children) for _, children in commands('class', policies.get(name, [])))]
    profile = [line for line in lines('copp profile') if line.split()[-1] != 'none']
    assert policing or profile, 'no Control Plane Policing: control-plane has no service-policy input that polices'
