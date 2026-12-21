import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234200_implement_replay_resistant_authentication',
    platform=['fortinet'],
)
def rule_v_234200_implement_replay_resistant_authentication(configuration):
    """V-234200 (FGFW-ND-000205, CAT II): The FortiGate device must implement replay-resistant authentication
    mechanisms for network access to privileged accounts.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234200_implement_replay_resistant_authentication.ref
    """
    ALLOWED = ('tlsv1-2', 'tlsv1-3')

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
        versions = value(system_global, 'admin-https-ssl-versions', 'tlsv1-2 tlsv1-3').split()
        weak = [v for v in versions if v not in ALLOWED]
        assert not weak, f"admin-https-ssl-versions allows {', '.join(weak)}: only TLS 1.2 and 1.3 are allowed"
        assert value(system_global, 'admin-ssh-v1', 'disable') != 'enable', "SSH version 1 is enabled (admin-ssh-v1)"
