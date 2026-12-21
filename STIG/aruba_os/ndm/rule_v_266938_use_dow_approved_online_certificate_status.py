import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266938_use_dow_approved_online_certificate_status',
    platform=['aruba_os'],
)
def rule_v_266938_use_dow_approved_online_certificate_status(configuration):
    """V-266938 (ARBA-ND-000262, CAT I): AOS must be configured to use DoW-approved Online Certificate Status Protocol
    (OCSP) responders or Certificate Revocation Lists (CRLs) to validate certificates used for public key infrastructure
    (PKI)-based authentication.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266938_use_dow_approved_online_certificate_status.ref

    Passes when every trusted CA (`crypto-local pki TrustedCA`) has a revocation checkpoint (`crypto-local pki rcp`)
    whose first `revocation-check` method is OCSP with an `ocsp-url`, or CRL with a `crl-location` (the STIG title
    allows CRLs). Skips when no trusted CA is installed (no PKI).
    """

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

    cas = [line.split()[3] for line in lines('crypto-local pki TrustedCA') if len(line.split()) > 3]
    if not cas:
        pytest.skip('no trusted CA certificate: PKI-based authentication is not used')
    for ca in cas:
        rcp = commands(f'crypto-local pki rcp {ca}')
        assert rcp, f'trusted CA {ca} has no revocation checkpoint (crypto-local pki rcp)'
        methods = [line.split()[1:] for line in lines('revocation-check', rcp[0][1])]
        method = methods[-1][0] if methods and methods[-1] else 'none'
        assert method in ('ocsp', 'crl'), f'trusted CA {ca} revocation-check is {method}, must be ocsp or crl'
        source = 'ocsp-url' if method == 'ocsp' else 'crl-location'
        assert lines(source, rcp[0][1]), f'trusted CA {ca} checks revocation with {method} but has no {source}'
