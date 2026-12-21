import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_239930_use_fips_validated_keyed_hash_message',
    platform=['cisco_asa'],
)
def rule_v_239930_use_fips_validated_keyed_hash_message(configuration):
    """V-239930 (CASA-ND-001140, CAT I): The Cisco ASA must be configured to use FIPS-validated Keyed-Hash Message
    Authentication Code (HMAC) to protect the integrity of non-local maintenance and diagnostic communications.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239930_use_fips_validated_keyed_hash_message.ref

    Passes when `fips enable` is set, `ssh cipher encryption` is `fips` and `ssh key-exchange group` is
    Diffie-Hellman group 14 (or an ECDH NIST group). A missing `ssh key-exchange group` fails.
    `ssh cipher integrity` `low` or `all` (HMAC-MD5) fails too; SNMP authentication is V-239927.
    """
    CIPHER_LEVELS = ('fips',)  # accepted `ssh cipher encryption` settings
    FIPS_KEX = ('dh-group14-sha1', 'dh-group14-sha256', 'ecdh-group-nistp256', 'ecdh-group-nistp384',
                'ecdh-group-nistp521')
    WEAK_INTEGRITY = ('low', 'all')  # `ssh cipher integrity` settings that allow HMAC-MD5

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

    assert lines('fips enable'), 'no fips enable: FIPS mode is off'
    cipher = lines('ssh cipher encryption')
    assert cipher, 'no ssh cipher encryption: SSH uses the default (medium) ciphers, not only FIPS ciphers'
    assert cipher[0].split()[3:4] and cipher[0].split()[3] in CIPHER_LEVELS, \
        f"'{cipher[0]}': SSH is not restricted to FIPS ciphers ({', '.join(CIPHER_LEVELS)})"
    kex = lines('ssh key-exchange group')
    assert kex, 'no ssh key-exchange group: Diffie-Hellman group 14 key exchange is not configured'
    weak = [group for group in kex[0].split()[3:] if group not in FIPS_KEX]
    assert kex[0].split()[3:] and not weak, f"'{kex[0]}': key exchange {', '.join(weak) or 'missing'} is not allowed"
    integrity = lines('ssh cipher integrity')
    assert not (integrity and integrity[0].split()[3:4] and integrity[0].split()[3] in WEAK_INTEGRITY), \
        f"'{integrity[0] if integrity else ''}': SSH allows HMAC-MD5"
