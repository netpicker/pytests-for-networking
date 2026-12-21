import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266079_use_at_least_two_authentication_servers',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266079_use_at_least_two_authentication_servers(configuration):
    """V-266079 (F5BI-DM-300040, CAT I): The F5 BIG-IP appliance must be configured to use at least two authentication
    servers to authenticate administrative users.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266079_use_at_least_two_authentication_servers.ref

    Passes when the `auth source` type uses at least two different servers: RADIUS (`auth radius system-auth` servers,
    each an `auth radius-server` with its own `server` address), TACACS+ (`auth tacacs system-auth` servers, and
    `authentication use-all-servers`, "authenticate to each server until success"), LDAP, Active Directory or ClientCert
    LDAP (`auth ldap` / `auth cert-ldap system-auth` servers). Fails with local authentication. Whether the servers are
    online is not checked.
    """

    def tmsh(text):
        """The BIG-IP configuration (tmsh `show running-config` / `list`) as a tree: a list of [words, children].

        `sys sshd { banner enabled }` -> [[['sys', 'sshd'], [[['banner', 'enabled'], None]]]]: children is the block
        after the words, or None. A quoted string is one word without its quotes and may span lines (banner-text,
        the ntp include). An inline list `servers { a b }` is one child with the words ['a', 'b'].
        """
        tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[{}]|\n|[^\s{}"]+', text)
        position = 0

        def block():
            nonlocal position
            entries, words = [], []
            while position < len(tokens):
                token = tokens[position]
                position += 1
                if token == '}':
                    break
                if token == '{':
                    entries.append([words, block()])
                    words = []
                elif token == '\n':
                    if words:
                        entries.append([words, None])
                    words = []
                else:
                    words.append(re.sub(r'\\(.)', r'\1', token[1:-1]) if token.startswith('"') else token)
            if words:
                entries.append([words, None])
            return entries

        tree = []
        while position < len(tokens):
            tree += block()
        return tree

    tree = tmsh(str(configuration or ''))
    if not any(words[:1] in (['sys'], ['auth'], ['cm'], ['ltm'], ['net']) and children is not None
               for words, children in tree):
        pytest.skip('no BIG-IP configuration (tmsh show running-config) in the backup: back up the device first')

    def section(*path):
        """The block of the stanza `path` ('sys', 'sshd'), or [] when the backup leaves it out (all defaults)."""
        for words, children in tree:
            if words == list(path) and children is not None:
                return children
        return []

    def setting(block, key, default=None):
        """The value of `key` in a block: a string, the block of `key { ... }`, or default when it is left out."""
        for words, children in block or []:
            if words[:1] == [key]:
                return ' '.join(words[1:]) if children is None else children
        return default

    def objects(*kind):
        """{name: block} of the stanzas `kind <name>`; name without folder: 'Common/system-auth' -> 'system-auth'."""
        return {words[-1].split('/')[-1]: children for words, children in tree
                if words[:len(kind)] == list(kind) and len(words) == len(kind) + 1 and children is not None}

    def items(block):
        """The words of an inline list block: `servers { a b }` -> ['a', 'b']."""
        return [word for words, _ in block or [] for word in words]

    source = setting(section('auth', 'source'), 'type', 'local')
    assert source != 'local', 'auth source type is local: administrators are not authenticated by a server'
    kind = {'radius': 'radius', 'tacacs': 'tacacs', 'ldap': 'ldap', 'active-directory': 'ldap',
            'cert-ldap': 'cert-ldap'}.get(source, source)
    system_auth = objects('auth', kind).get('system-auth')
    assert system_auth is not None, f'auth source type is {source}, but auth {kind} system-auth is not configured'
    servers = [name.split('/')[-1] for name in items(setting(system_auth, 'servers', []))]
    if kind == 'radius':
        radius_servers = objects('auth', 'radius-server')
        servers = [setting(radius_servers.get(name), 'server', name) for name in servers]
    servers = sorted(set(servers))
    assert len(servers) >= 2, f'auth {kind} system-auth has {len(servers)} server(s): configure at least two'
    if kind == 'tacacs':
        mode = setting(system_auth, 'authentication', 'use-first-server')  # BIG-IP default: use-first-server
        assert mode == 'use-all-servers', \
            f'auth tacacs system-auth authentication is {mode}: set use-all-servers to try each server until success'
