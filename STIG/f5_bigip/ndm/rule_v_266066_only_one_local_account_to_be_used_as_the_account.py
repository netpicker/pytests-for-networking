import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266066_only_one_local_account_to_be_used_as_the_account',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266066_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-266066 (F5BI-DM-300009, CAT II): The F5 BIG-IP appliance must be configured with only one local account to be
    used as the account of last resort in the event the authentication server is unavailable.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266066_only_one_local_account_to_be_used_as_the_account.ref

    Passes when there is one local account (`auth user`), and when `ACCOUNT_OF_LAST_RESORT` is set, it is that account.
    """
    ACCOUNT_OF_LAST_RESORT = None  # name of the one local account allowed, e.g. 'admin'; None: any one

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

    users = [words[2] for words, children in tree if words[:2] == ['auth', 'user'] and len(words) == 3]
    assert len(users) <= 1, \
        f'{len(users)} local accounts ({", ".join(users)}): only the account of last resort may be a local account'
    if ACCOUNT_OF_LAST_RESORT is not None:
        assert users == [ACCOUNT_OF_LAST_RESORT], \
            f'the local account is {", ".join(users) or "missing"}, not {ACCOUNT_OF_LAST_RESORT}'
