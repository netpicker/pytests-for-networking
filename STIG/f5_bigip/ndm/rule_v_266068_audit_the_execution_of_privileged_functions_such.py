import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266068_audit_the_execution_of_privileged_functions_such',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266068_audit_the_execution_of_privileged_functions_such(configuration):
    """V-266068 (F5BI-DM-300012, CAT II): The F5 BIG-IP appliance must be configured to audit the execution of
    privileged functions such as accounts additions and changes.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266068_audit_the_execution_of_privileged_functions_such.ref

    Passes when `sys daemon-log-settings tmm` logs `os-log-level` and `ssl-log-level` at informational (the default) or
    debug, `sys daemon-log-settings mcpd` has `audit` enabled (default disabled) and `log-level` notice (the default) or
    more verbose, and, when the backup has `sys db` entries, `log.ssl.level` is informational or debug (default
    warning). The configuration backup (`show running-config`) has no `sys db`: then `log.ssl.level` is not checked.
    """
    LEVELS = ('emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'informational', 'debug')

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

    def at_least(level, minimum):
        return level in LEVELS and LEVELS.index(level) >= LEVELS.index(minimum)

    tmm = section('sys', 'daemon-log-settings', 'tmm')
    mcpd = section('sys', 'daemon-log-settings', 'mcpd')
    failures = []
    for key in ('os-log-level', 'ssl-log-level'):
        level = setting(tmm, key, 'informational')  # BIG-IP default: informational
        if not at_least(level, 'informational'):
            failures.append(f'sys daemon-log-settings tmm {key} is {level}, must be informational')
    audit = setting(mcpd, 'audit', 'disabled')  # BIG-IP default: disabled
    if audit not in ('enabled', 'verbose', 'debug'):
        failures.append(f'sys daemon-log-settings mcpd audit is {audit}, must be enabled')
    level = setting(mcpd, 'log-level', 'notice')  # BIG-IP default: notice
    if not at_least(level, 'notice'):
        failures.append(f'sys daemon-log-settings mcpd log-level is {level}, must be notice')
    ssl_level = db('log.ssl.level', 'warning')  # None: the backup has no sys db
    if ssl_level is not None and not at_least(ssl_level, 'informational'):
        failures.append(f'sys db log.ssl.level is {ssl_level}, must be informational')
    assert not failures, '; '.join(failures)
