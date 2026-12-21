import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234165_have_only_one_local_account_to_be_used',
    platform=['fortinet'],
)
def rule_v_234165_have_only_one_local_account_to_be_used(configuration):
    """V-234165 (FGFW-ND-000030, CAT II): The FortiGate device must have only one local account to be used as the
    account of last resort in the event the authentication server is unavailable.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234165_have_only_one_local_account_to_be_used.ref

    Local accounts are administrators without `set remote-auth enable`.
    """
    ACCOUNT_OF_LAST_RESORT = 'admin'  # the one local account allowed: edit to match your site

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

    local = [name for block in required('system admin') for name, admin in block['edit'].items()
             if value(admin, 'remote-auth', 'disable') != 'enable']
    assert set(local) <= {ACCOUNT_OF_LAST_RESORT}, f"local administrator accounts besides the account of last resort " \
        f"'{ACCOUNT_OF_LAST_RESORT}': {', '.join(n for n in local if n != ACCOUNT_OF_LAST_RESORT)}"
