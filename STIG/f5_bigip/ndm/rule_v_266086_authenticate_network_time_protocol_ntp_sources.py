import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266086_authenticate_network_time_protocol_ntp_sources',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266086_authenticate_network_time_protocol_ntp_sources(configuration):
    """V-266086 (F5BI-DM-300048, CAT II): The F5 BIG-IP appliance must authenticate Network Time Protocol (NTP) sources
    using authentication that is cryptographically based.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266086_authenticate_network_time_protocol_ntp_sources.ref

    Passes when every NTP server is a `server <address> key <n>` line in the `sys ntp include` whose key is trusted
    (`trustedkey <n>`), and the `sys ntp servers` list (servers without a key) has no other servers. Skips when no NTP
    server is configured. Whether /etc/ntp/keys holds the keys is not checked.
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

    def items(block):
        """The words of an inline list block: `servers { a b }` -> ['a', 'b']."""
        return [word for words, _ in block or [] for word in words]

    ntp = section('sys', 'ntp')
    include = setting(ntp, 'include', '')
    trusted = {key for line in re.findall(r'\btrustedkey((?:\s+\d+)+)', include) for key in line.split()}
    authenticated, failures = set(), []
    for server, options in re.findall(r'^\s*server\s+(\S+)(.*)$', include, re.M):
        key = re.search(r'\bkey\s+(\d+)', options)
        if not key:
            failures.append(f'NTP server {server} has no key')
        elif key.group(1) not in trusted:
            failures.append(f'NTP server {server} uses key {key.group(1)}, which is not a trustedkey')
        else:
            authenticated.add(server)
    servers = items(setting(ntp, 'servers', []))
    failures += [f'NTP server {server} (sys ntp servers) is not authenticated' for server in servers
                 if server not in authenticated]
    if not servers and not re.search(r'^\s*server\s', include, re.M):
        pytest.skip('no NTP server configured (sys ntp)')
    assert not failures, '; '.join(failures)
