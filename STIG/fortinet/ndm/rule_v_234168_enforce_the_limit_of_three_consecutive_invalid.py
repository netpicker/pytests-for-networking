import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234168_enforce_the_limit_of_three_consecutive_invalid',
    platform=['fortinet'],
)
def rule_v_234168_enforce_the_limit_of_three_consecutive_invalid(configuration):
    """V-234168 (FGFW-ND-000045, CAT II): The FortiGate device must enforce the limit of three consecutive invalid
    logon attempts, after which time it must lock out the user account from accessing the device for 15 minutes.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234168_enforce_the_limit_of_three_consecutive_invalid.ref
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

    failures = []
    for system_global in required('system global'):
        threshold = int(value(system_global, 'admin-lockout-threshold', '3'))
        duration = int(value(system_global, 'admin-lockout-duration', '60'))
        if threshold > 3:
            failures.append(f'admin-lockout-threshold is {threshold}, at most 3 allowed')
        if duration < 900:
            failures.append(f'admin-lockout-duration is {duration} seconds, at least 900 required')
    assert not failures, '; '.join(failures)
