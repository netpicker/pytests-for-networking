import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266069_enforce_the_limit_of_three_consecutive_invalid',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266069_enforce_the_limit_of_three_consecutive_invalid(configuration):
    """V-266069 (F5BI-DM-300013, CAT II): The F5 BIG-IP appliance must be configured to enforce the limit of three
    consecutive invalid logon attempts, after which time it must block any login attempt for at least 15 minutes.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266069_enforce_the_limit_of_three_consecutive_invalid.ref

    Passes when `auth password-policy` has `max-login-failures` of 1 to `MAX_ATTEMPTS` (default 0: no lockout) and a
    `lockout-duration` of at least `LOCKOUT_MIN` seconds, or 0 (locked until an administrator unlocks the account). A
    missing `lockout-duration` is taken as 0.
    """
    MAX_ATTEMPTS = 3
    LOCKOUT_MIN = 900  # seconds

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

    policy = section('auth', 'password-policy')
    attempts = setting(policy, 'max-login-failures', '0')  # BIG-IP default: 0, no lockout
    assert attempts.isdigit() and 0 < int(attempts) <= MAX_ATTEMPTS, \
        f'auth password-policy max-login-failures is {attempts}: lock accounts after {MAX_ATTEMPTS} failed logins'
    duration = setting(policy, 'lockout-duration', '0')
    assert duration.isdigit() and (int(duration) == 0 or int(duration) >= LOCKOUT_MIN), \
        f'auth password-policy lockout-duration is {duration} seconds, must be at least {LOCKOUT_MIN}'
