import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234221_require_that_when_a_password_is_changed',
    platform=['fortinet'],
)
def rule_v_234221_require_that_when_a_password_is_changed(configuration):
    """V-234221 (FGFW-ND-000311, CAT II): The FortiGate device must require that when a password is changed, the
    characters are changed in at least eight of the positions within the password.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234221_require_that_when_a_password_is_changed.ref

    Accepts `set change-8-characters enable` (as the STIG gives it) or `set min-change-characters` of 8 or more.
    """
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

    for policy in required('system password-policy'):
        assert value(policy, 'status', 'disable') == 'enable', "the password policy is disabled"
        assert 'admin-password' in value(policy, 'apply-to', 'admin-password').replace('"', '').split(), \
            "the password policy doesn't apply to administrator passwords"
        changed = int(value(policy, 'min-change-characters', '0') or 0)
        assert value(policy, 'change-8-characters', 'disable') == 'enable' or changed >= 8, \
            "a new password doesn't have to change at least 8 characters (change-8-characters)"
