import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234201_authenticate_snmp_messages_using_a_fips_validated',
    platform=['fortinet'],
)
def rule_v_234201_authenticate_snmp_messages_using_a_fips_validated(configuration):
    """V-234201 (FGFW-ND-000210, CAT II): The FortiGate device must authenticate SNMP messages using a FIPS-validated
    Keyed-Hash Message Authentication Code (HMAC).

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234201_authenticate_snmp_messages_using_a_fips_validated.ref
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

    users = {name: user for block in sections('system snmp user') for name, user in block['edit'].items()}
    communities = [value(c, 'name', n) for block in sections('system snmp community') for n, c in block['edit'].items()
                   if value(c, 'status', 'enable') == 'enable']
    if not users and not communities:
        pytest.skip('SNMP is not configured: not applicable')
    assert not communities, f"SNMPv1/v2c communities don't authenticate messages: {', '.join(communities)}"
    weak = [name for name, user in users.items() if value(user, 'status', 'enable') == 'enable' and (
        value(user, 'security-level', 'no-auth-no-priv') not in ('auth-no-priv', 'auth-priv')
        or not value(user, 'auth-proto', 'sha').startswith('sha'))]
    assert not weak, f"SNMPv3 users without SHA authentication: {', '.join(weak)}"
