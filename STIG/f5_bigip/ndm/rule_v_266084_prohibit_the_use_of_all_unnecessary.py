import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266084_prohibit_the_use_of_all_unnecessary',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266084_prohibit_the_use_of_all_unnecessary(configuration):
    """V-266084 (F5BI-DM-300045, CAT I): The F5 BIG-IP appliance must be configured to prohibit the use of all
    unnecessary and/or nonsecure functions, ports, protocols, and/or services.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266084_prohibit_the_use_of_all_unnecessary.ref

    Passes when no enabled virtual server (`ltm virtual`) listens on a port in `PROHIBITED_PORTS`. Skips when there are
    no virtual servers. Which other ports are unnecessary depends on the PPSM CAL and the System Security Plan and is
    not checked.
    """
    PROHIBITED_PORTS = {'ftp': '21', 'telnet': '23', 'tftp': '69', 'finger': '79', 'exec': '512',
                        'login': '513'}  # nonsecure services; add the ones the PPSM CAL prohibits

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

    virtuals = objects('ltm', 'virtual')
    if not virtuals:
        pytest.skip('no virtual servers (ltm virtual): nothing listens on traffic ports')
    prohibited = set(PROHIBITED_PORTS) | set(PROHIBITED_PORTS.values())
    failures = []
    for name, virtual in sorted(virtuals.items()):
        if any(words == ['disabled'] for words, _ in virtual):
            continue
        address = setting(virtual, 'destination', '').split('/')[-1]  # 10.1.20.10:443, or 2001:db8::10.443 for IPv6
        port = address.rsplit('.', 1)[-1] if address.count(':') > 1 else address.rsplit(':', 1)[-1]
        if port in prohibited:
            failures.append(f'virtual server {name} listens on {port}')
    assert not failures, '; '.join(failures)
