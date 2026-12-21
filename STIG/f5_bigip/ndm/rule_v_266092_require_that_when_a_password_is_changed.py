import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266092_require_that_when_a_password_is_changed',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266092_require_that_when_a_password_is_changed(configuration):
    """V-266092 (F5BI-DM-300054, CAT II): The F5 BIG-IP appliance must require that when a password is changed, the
    characters are changed in at least eight of the positions within the password.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266092_require_that_when_a_password_is_changed.ref

    Passes when `sys db password.difok` is at least 8. The configuration backup (`show running-config`) has no `sys db`:
    then this is a manual check. In a backup with `sys db` entries a missing password.difok is the BIG-IP default, 8.
    """
    DIFOK_MIN = 8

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

    def db(key, default=None):
        """The value of `sys db <key>`; None when the backup has no sys db (show running-config leaves it out)."""
        found = {words[2]: setting(children, 'value') for words, children in tree
                 if words[:2] == ['sys', 'db'] and len(words) == 3 and children is not None}
        return found.get(key, default) if found else None

    value = db('password.difok', '8')  # BIG-IP default: 8
    if value is None:
        pytest.skip('manual check: the backup has no sys db: verify tmsh list sys db password.difok is at least 8')
    assert value.isdigit() and int(value) >= DIFOK_MIN, \
        f'sys db password.difok is {value}, must be at least {DIFOK_MIN}'
