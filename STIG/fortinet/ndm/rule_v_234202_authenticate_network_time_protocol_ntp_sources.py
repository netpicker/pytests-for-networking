import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234202_authenticate_network_time_protocol_ntp_sources',
    platform=['fortinet'],
)
def rule_v_234202_authenticate_network_time_protocol_ntp_sources(configuration):
    """V-234202 (FGFW-ND-000215, CAT II): The FortiGate device must authenticate Network Time Protocol (NTP) sources
    using authentication that is cryptographically based.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234202_authenticate_network_time_protocol_ntp_sources.ref

    Checked in the configuration (`set authentication enable` and a `key-id` on every NTP server) instead of with
    the STIG's `diagnose sys ntp status` command.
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

    for ntp in required('system ntp'):
        assert value(ntp, 'ntpsync', 'enable') == 'enable', "NTP synchronization is disabled"
        assert value(ntp, 'type', 'fortiguard') == 'custom', "NTP uses the FortiGuard servers without authentication"
        servers = ntp['config'].get('ntpserver', {'edit': {}})['edit']
        assert servers, "no NTP servers configured"
        unauthenticated = [value(s, 'server', n) for n, s in servers.items()
                           if value(s, 'authentication', 'disable') != 'enable' or not value(s, 'key-id')]
        assert not unauthenticated, f"NTP servers without authentication: {', '.join(unauthenticated)}"
