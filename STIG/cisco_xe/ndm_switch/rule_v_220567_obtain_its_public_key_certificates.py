import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220567_obtain_its_public_key_certificates',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220567_obtain_its_public_key_certificates(configuration):
    """V-220567 (CISC-ND-001440, CAT II): The Cisco switch must be configured to obtain its public key certificates from
    an appropriate certificate policy through an approved service provider.

    Cisco IOS XE Switch NDM STIG V3R4 (02 Jul 2025).
    Check and fix text: rule_v_220567_obtain_its_public_key_certificates.ref
    Manual check: the configuration doesn't show whether a CA is DoD-approved.

    Skips: not applicable without CA trustpoints (`crypto pki trustpoint` other than the self-signed and Cisco licensing
    ones), otherwise a manual check that the CAs are DoD-approved.
    """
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

    builtin = ('TP-self-signed-', 'SLA-TrustPoint', 'CISCO_IDEVID_SUDI')
    trustpoints = [(line.split()[3], [child for child, _ in children]) for line, children
                   in commands('crypto pki trustpoint') if len(line.split()) > 3]
    ca = [name for name, children in trustpoints if not name.startswith(builtin)
          and 'enrollment selfsigned' not in children]
    if not ca:
        pytest.skip('no CA trustpoints (public key certificates) in the configuration: not applicable')
    pytest.skip(f"manual check: verify trustpoint {', '.join(ca)} enrolls with a DoD-approved CA")
