import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_255961_implement_cryptographic_mechanisms_using_a_fips',
    platform=['arista_eos'],
)
def rule_v_255961_implement_cryptographic_mechanisms_using_a_fips(configuration):
    """V-255961 (ARST-ND-000700, CAT I): The Arista network device must be configured to implement cryptographic
    mechanisms using a FIPS 140-2 approved algorithm to protect the confidentiality of remote maintenance sessions.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255961_implement_cryptographic_mechanisms_using_a_fips.ref

    Passes when `management ssh` has a `cipher` line and every cipher on it is in `FIPS_CIPHERS` (AES-CTR and
    AES-GCM). A missing `cipher` line fails: the EOS default list includes AES-CBC and 3DES.
    """
    FIPS_CIPHERS = ('aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com')

    def eos(text):
        """The EOS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `management ssh` -> [['idle-timeout 10', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner login`, with its text (up to
        `EOF`) as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            if line in ('banner login', 'banner motd'):
                body = []
                for following in lines:
                    if following.strip() == 'EOF':
                        break
                    body.append(following)
                tree.append([line, [['\n'.join(body).strip(), []]]])
                stack = [(-1, tree)]
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = eos(str(configuration or ''))
    if not any(line.split()[0] in ('hostname', 'interface', 'management', 'username', 'end') for line, _ in tree):
        pytest.skip('no EOS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    ciphers = [line.split()[1:] for _, children in commands('management ssh') for line in lines('cipher', children)]
    assert ciphers, 'management ssh has no cipher line: the EOS default ciphers include AES-CBC'
    weak = [cipher for cipher in ciphers[0] if cipher not in FIPS_CIPHERS]
    assert not weak, f"management ssh allows ciphers other than AES-CTR/GCM: {', '.join(weak)}"
