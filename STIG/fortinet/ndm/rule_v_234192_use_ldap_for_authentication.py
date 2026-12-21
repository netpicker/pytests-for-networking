import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234192_use_ldap_for_authentication',
    platform=['fortinet'],
)
def rule_v_234192_use_ldap_for_authentication(configuration):
    """V-234192 (FGFW-ND-000165, CAT II): The FortiGate device must use LDAP for authentication.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234192_use_ldap_for_authentication.ref

    Every administrator except the account of last resort must use remote authentication with a user group that
    contains an LDAP server.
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

    ldap_servers = {name for block in sections('user ldap') for name in block['edit']}
    ldap_groups = set()
    for block in sections('user group'):
        for name, group in block['edit'].items():
            members = {a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', group['set'].get('member', ''))}
            matches = {value(m, 'server-name') for m in group['config'].get('match', {'edit': {}})['edit'].values()}
            if (members | matches) & ldap_servers:
                ldap_groups.add(name)
    admins = {name: admin for block in required('system admin') for name, admin in block['edit'].items()}
    offending = [name for name, admin in admins.items() if name != ACCOUNT_OF_LAST_RESORT and (
        value(admin, 'remote-auth', 'disable') != 'enable' or value(admin, 'remote-group') not in ldap_groups)]
    assert not offending, f"administrators not authenticated by LDAP: {', '.join(offending)}"
