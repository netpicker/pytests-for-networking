import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255959_authenticate_snmp_messages_using_a_fips_validated',
    platform=['arista_eos'],
)
def rule_v_255959_authenticate_snmp_messages_using_a_fips_validated(configuration):
    """V-255959 (ARST-ND-000660, CAT II): The Arista network device must be configured to authenticate SNMP messages
    using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC).

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255959_authenticate_snmp_messages_using_a_fips_validated.ref

    Fails on SNMPv1/v2c (`snmp-server community`, a v1/v2c `snmp-server group`, `user` or `host`), on a v3 group
    without authentication (`noauth`), and on a v3 user without `auth` or with an authentication not in
    `FIPS_AUTHENTICATION`. Skips when SNMP has no community, group, user or host.
    """
    FIPS_AUTHENTICATION = ('sha', 'sha224', 'sha256', 'sha384', 'sha512')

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

    snmp = lines('snmp-server community') + lines('snmp-server group') + lines('snmp-server user') \
        + lines('snmp-server host')
    if not snmp:
        pytest.skip('SNMP is not configured: not applicable')
    failures = [f"SNMP community: '{' '.join(line.split()[:3])} ...'" for line in lines('snmp-server community')]
    for line in lines('snmp-server group'):
        words = line.split()
        if {'v1', 'v2c'} & set(words):
            failures.append(f'SNMPv1/v2c group: {line}')
        elif 'noauth' in words:
            failures.append(f'SNMPv3 group without authentication: {line}')
    for line in lines('snmp-server user'):
        words = line.split()
        name = words[2] if len(words) > 2 else '?'
        if {'v1', 'v2c'} & set(words):
            failures.append(f'SNMPv1/v2c user {name}')
        elif 'auth' not in words[:-1]:
            failures.append(f'SNMPv3 user {name} has no authentication')
        elif words[words.index('auth') + 1] not in FIPS_AUTHENTICATION:
            failures.append(f"SNMPv3 user {name} authenticates with {words[words.index('auth') + 1]}")
    for line in lines('snmp-server host'):
        words = line.split()
        if 'version' not in words[:-1] or words[words.index('version') + 1] != '3':
            failures.append(f"SNMPv1/v2c host {words[2] if len(words) > 2 else '?'}")
        elif 'noauth' in words:
            failures.append(f'SNMPv3 host {words[2]} without authentication')
    assert not failures, '; '.join(failures)
