import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_234212_implement_cryptographic_mechanisms_using_a_fips',
    platform=['fortinet'],
)
def rule_v_234212_implement_cryptographic_mechanisms_using_a_fips(configuration):
    """V-234212 (FGFW-ND-000265, CAT I): The FortiGate device must implement cryptographic mechanisms using a FIPS
    140-2 approved algorithm to protect the confidentiality of remote maintenance sessions.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234212_implement_cryptographic_mechanisms_using_a_fips.ref

    No interface may allow HTTP or Telnet, and the management interface must allow HTTPS and SSH.
    """
    INSECURE = ('http', 'telnet')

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

    interfaces = {name: i for block in required('system interface') for name, i in block['edit'].items()}
    access = {name: value(i, 'allowaccess').split() for name, i in interfaces.items()}
    insecure = [f"{name} ({', '.join(p for p in protocols if p in INSECURE)})"
                for name, protocols in access.items() if set(protocols) & set(INSECURE)]
    assert not insecure, f"interfaces that allow unencrypted administrative access: {', '.join(insecure)}"
    assert any({'https', 'ssh'} <= set(protocols) for protocols in access.values()), \
        "no interface allows administrative access over both HTTPS and SSH"
