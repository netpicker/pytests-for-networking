import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266067_assign_appropriate_user_roles_or_access_levels',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266067_assign_appropriate_user_roles_or_access_levels(configuration):
    """V-266067 (F5BI-DM-300010, CAT I): The F5 BIG-IP appliance must be configured to assign appropriate user roles or
    access levels to authenticated users.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266067_assign_appropriate_user_roles_or_access_levels.ref
    Manual check: whether the roles fit the users is organization knowledge.

    Fails when administrators log in through an authentication server and `auth remote-user default-role` (the role of a
    remote user that matches no remote role group) is not in `ALLOWED_DEFAULT_ROLES`. Otherwise a manual check: whether
    each remote role group (`auth remote-role`), or each local user, has the appropriate role is organization knowledge.
    """
    ALLOWED_DEFAULT_ROLES = ('no-access',)  # default role of remote users without a role group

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

    source = setting(section('auth', 'source'), 'type', 'local')
    if source == 'local':
        pytest.skip('manual check: administrators log in with local accounts: verify each auth user has the '
                    'appropriate role (partition-access)')
    default_role = setting(section('auth', 'remote-user'), 'default-role', 'no-access')  # BIG-IP default: no-access
    assert default_role in ALLOWED_DEFAULT_ROLES, \
        f'auth remote-user default-role is {default_role}: every {source} user without a remote role group gets it'
    pytest.skip('manual check: verify the remote role groups (tmsh list auth remote-role) give each group the '
                'appropriate role')
