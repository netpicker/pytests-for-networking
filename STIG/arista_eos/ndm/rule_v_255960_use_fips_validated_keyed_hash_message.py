import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_255960_use_fips_validated_keyed_hash_message',
    platform=['arista_eos'],
)
def rule_v_255960_use_fips_validated_keyed_hash_message(configuration):
    """V-255960 (ARST-ND-000690, CAT I): The Arista network devices must use FIPS-validated Keyed-Hash Message
    Authentication Code (HMAC) to protect the integrity of remote maintenance sessions.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255960_use_fips_validated_keyed_hash_message.ref

    Passes when `management ssh` has a `mac` line and every MAC on it is in `FIPS_MACS`. A missing `mac` line
    fails: the EOS default list includes hmac-sha1.
    """
    FIPS_MACS = ('hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com')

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

    macs = [line.split()[1:] for _, children in commands('management ssh') for line in lines('mac', children)]
    assert macs, 'management ssh has no mac line: the EOS default MACs include hmac-sha1'
    weak = [mac for mac in macs[0] if mac not in FIPS_MACS]
    assert not weak, f"management ssh allows MACs that are not FIPS-validated SHA-2: {', '.join(weak)}"
