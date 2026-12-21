import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_234218_be_configured_to_send_log_data_to_a_central_log',
    platform=['fortinet'],
)
def rule_v_234218_be_configured_to_send_log_data_to_a_central_log(configuration):
    """V-234218 (FGFW-ND-000295, CAT I): The FortiGate device must be configured to send log data to a central log
    server for the purpose of forwarding alerts to the administrators and the ISSO.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234218_be_configured_to_send_log_data_to_a_central_log.ref
    """
    TARGETS = ('fortianalyzer', 'fortianalyzer2', 'fortianalyzer3', 'syslogd', 'syslogd2', 'syslogd3', 'syslogd4')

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

    enabled = [target for target in TARGETS for setting in sections(f'log {target} setting')
               if value(setting, 'status', 'disable') == 'enable' and value(setting, 'server')]
    if not enabled:
        enabled = [setting for setting in sections('log fortianalyzer-cloud setting')
                   if value(setting, 'status', 'disable') == 'enable']
    assert enabled, "no FortiAnalyzer or syslog server is enabled: logs are not sent to a central log server"
