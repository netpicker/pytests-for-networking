import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234219_limit_the_number_of_logon_and_user_sessions',
    platform=['fortinet'],
)
def rule_v_234219_limit_the_number_of_logon_and_user_sessions(configuration):
    """V-234219 (FGFW-ND-000300, CAT II): The FortiGate device must limit the number of logon and user sessions.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234219_limit_the_number_of_logon_and_user_sessions.ref

    Set ADMIN_LOGIN_MAX to also check `admin-login-max` against the organization-defined number.
    """
    ADMIN_LOGIN_MAX = None  # organization-defined maximum of administrator sessions, e.g. 10; None: not checked

    def sections(path):
        """Every `config <path>` block of the FortiOS configuration, also inside `config global` and VDOMs.

        A block is a dict: 'set' maps a setting to its value, 'edit' an entry name to its block and 'config' a
        sub-section path to its block.
        """
        found, stack = [], [{'set': {}, 'edit': {}, 'config': {}}]
        lines = iter(str(configuration or '').splitlines())
        for line in lines:
            line = line.strip()
            if line.startswith('config '):
                block, section = {'set': {}, 'edit': {}, 'config': {}}, line[7:].replace('"', '').strip()
                stack[-1]['config'][section] = block
                if section == path:
                    found.append(block)
                stack.append(block)
            elif line.startswith('edit '):
                block = {'set': {}, 'edit': {}, 'config': {}}
                stack[-1]['edit'][line[5:].strip().strip('"')] = block
                stack.append(block)
            elif line in ('next', 'end'):
                if len(stack) > 1:
                    stack.pop()
            elif line.startswith('set '):
                setting, _, text = line[4:].partition(' ')
                while len(re.findall(r'(?<!\\)"', text)) % 2:  # a quoted value that spans lines
                    text += '\n' + next(lines, '"')
                stack[-1]['set'][setting] = text.strip()
        return found

    def required(path):
        """The `config <path>` blocks; skips the rule when the backup has none."""
        found = sections(path)
        if not found:
            pytest.skip(f"no 'config {path}' in the configuration: back up the device first")
        return found

    def value(block, setting, default=''):
        """A setting's value without its quotes, or the FortiOS default when the configuration doesn't show it."""
        text = block['set'].get(setting, default)
        return text[1:-1] if len(text) > 1 and text[0] == text[-1] == '"' else text

    for system_global in required('system global'):
        assert value(system_global, 'admin-concurrent', 'enable') == 'disable', \
            "admin-concurrent is enabled: an administrator can log in from several places at once"
        if ADMIN_LOGIN_MAX is not None:
            sessions = int(value(system_global, 'admin-login-max', '100'))
            assert sessions <= ADMIN_LOGIN_MAX, f"admin-login-max is {sessions}, at most {ADMIN_LOGIN_MAX} allowed"
