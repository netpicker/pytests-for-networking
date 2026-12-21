import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266135_restrict_a_consistent_inbound_ip_for_the_entire',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266135_restrict_a_consistent_inbound_ip_for_the_entire(configuration):
    """V-266135 (F5BI-DM-300099, CAT II): The F5 BIG-IP appliance must be configured to restrict a consistent inbound IP
    for the entire management session.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266135_restrict_a_consistent_inbound_ip_for_the_entire.ref

    Passes when `sys httpd auth-pam-validate-ip` is on. A missing setting is the BIG-IP default, on.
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

    validate = setting(section('sys', 'httpd'), 'auth-pam-validate-ip', 'on')  # BIG-IP default: on
    assert validate == 'on', \
        f'sys httpd auth-pam-validate-ip is {validate}: a web session may continue from another IP address'
