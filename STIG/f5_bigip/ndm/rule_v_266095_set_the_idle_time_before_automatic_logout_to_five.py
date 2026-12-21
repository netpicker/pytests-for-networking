import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266095_set_the_idle_time_before_automatic_logout_to_five',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266095_set_the_idle_time_before_automatic_logout_to_five(configuration):
    """V-266095 (F5BI-DM-300057, CAT I): The F5 BIG-IP appliance must set the idle time before automatic logout to five
    minutes of inactivity except to fulfill documented and validated mission requirements.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266095_set_the_idle_time_before_automatic_logout_to_five.ref

    Passes when each idle timeout is 1 to `IDLE_TIMEOUT_MAX` seconds: `sys httpd auth-pam-idle-timeout` (default 1200)
    with `auth-pam-dashboard-timeout on` (default off), `sys global-settings console-inactivity-timeout` and `sys sshd
    inactivity-timeout` (default 0: none), and `cli global-settings idle-timeout` in minutes (default disabled). Set
    `IDLE_TIMEOUT_MAX` higher only for a documented and validated mission requirement.
    """
    IDLE_TIMEOUT_MAX = 300  # seconds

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

    def within(value, maximum):
        return value.isdigit() and 0 < int(value) <= maximum

    httpd = section('sys', 'httpd')
    timeouts = [
        ('sys httpd auth-pam-idle-timeout', setting(httpd, 'auth-pam-idle-timeout', '1200'), IDLE_TIMEOUT_MAX),
        ('sys global-settings console-inactivity-timeout',
         setting(section('sys', 'global-settings'), 'console-inactivity-timeout', '0'), IDLE_TIMEOUT_MAX),
        ('sys sshd inactivity-timeout', setting(section('sys', 'sshd'), 'inactivity-timeout', '0'), IDLE_TIMEOUT_MAX),
        ('cli global-settings idle-timeout (minutes)',
         setting(section('cli', 'global-settings'), 'idle-timeout', 'disabled'), IDLE_TIMEOUT_MAX // 60),
    ]
    failures = [f'{where} is {value}, must be 1 to {maximum}' for where, value, maximum in timeouts
                if not within(value, maximum)]
    dashboard = setting(httpd, 'auth-pam-dashboard-timeout', 'off')  # BIG-IP default: off
    if dashboard != 'on':
        failures.append(f'sys httpd auth-pam-dashboard-timeout is {dashboard}, must be on')
    assert not failures, '; '.join(failures)
