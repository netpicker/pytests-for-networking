import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266134_display_the_standard_mandatory_dow_notice',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266134_display_the_standard_mandatory_dow_notice(configuration):
    """V-266134 (F5BI-DM-300098, CAT II): The F5 BIG-IP appliance must be configured to display the Standard Mandatory
    DoW Notice and Consent Banner when accessing via SSH.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266134_display_the_standard_mandatory_dow_notice.ref

    Passes when `sys sshd` has `banner enabled` (default disabled) and a `banner-text` that contains the start of the
    DoD Notice and Consent Banner, or the short banner for limited displays. Only the start of the banner is compared.
    """
    BANNER = 'You are accessing a U.S. Government (USG) Information System (IS)'  # start of the DoD banner
    SHORT_BANNER = "I've read & consent to terms in IS user agreem't."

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

    sshd = section('sys', 'sshd')
    assert setting(sshd, 'banner', 'disabled') == 'enabled', 'sys sshd banner is disabled: SSH shows no login banner'
    text = ' '.join(setting(sshd, 'banner-text', '').split())
    assert BANNER in text or SHORT_BANNER in text, \
        f'sys sshd banner-text is not the DoD Notice and Consent Banner: {text[:80] or "empty"}'
