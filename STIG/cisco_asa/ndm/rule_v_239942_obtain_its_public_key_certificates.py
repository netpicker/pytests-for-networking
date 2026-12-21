import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239942_obtain_its_public_key_certificates',
    platform=['cisco_asa'],
)
def rule_v_239942_obtain_its_public_key_certificates(configuration):
    """V-239942 (CASA-ND-001370, CAT II): The Cisco ASA must be configured to obtain its public key certificates from an
    appropriate certificate policy through an approved service provider.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239942_obtain_its_public_key_certificates.ref

    Manual check: the configuration doesn't show who issued the certificates. Not applicable without a
    `crypto ca trustpoint` (Cisco's built-in `_SmartCallHome_ServerCA` is left out).
    """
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

    trustpoints = [line.split()[3] for line in lines('crypto ca trustpoint') if len(line.split()) > 3
                   and line.split()[3] != '_SmartCallHome_ServerCA']
    if not trustpoints:
        pytest.skip('no crypto ca trustpoint: PKI certificates are not used (not applicable)')
    pytest.skip(f"manual check: verify the CAs of trustpoint {', '.join(trustpoints)} are DoD or DoD-approved "
                '(show crypto ca certificates)')
