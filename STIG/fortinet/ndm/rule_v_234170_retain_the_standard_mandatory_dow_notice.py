import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234170_retain_the_standard_mandatory_dow_notice',
    platform=['fortinet'],
)
def rule_v_234170_retain_the_standard_mandatory_dow_notice(configuration):
    """V-234170 (FGFW-ND-000055, CAT II): The FortiGate device must retain the Standard Mandatory DoW Notice and
    Consent Banner on the screen until the administrator acknowledges the usage conditions and takes explicit
    actions to log on for further access.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234170_retain_the_standard_mandatory_dow_notice.ref

    With `set pre-login-banner enable` the banner stays on screen until the administrator accepts it.
    """
    BANNER = 'You are accessing a U.S. Government (USG) Information System (IS)'  # start of the DoW banner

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
        assert value(system_global, 'pre-login-banner', 'disable') == 'enable', \
            "the pre-login banner is disabled: set pre-login-banner enable in config system global"
    texts = [' '.join(value(message, 'buffer').split())
             for message in sections('system replacemsg admin pre_admin-disclaimer-text')]
    assert any(BANNER in text for text in texts), \
        "the pre-login banner (replacemsg admin pre_admin-disclaimer-text) is not the Standard Mandatory DoW Notice"
