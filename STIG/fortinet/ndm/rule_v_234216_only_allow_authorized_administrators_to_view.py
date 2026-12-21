import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_234216_only_allow_authorized_administrators_to_view',
    platform=['fortinet'],
)
def rule_v_234216_only_allow_authorized_administrators_to_view(configuration):
    """V-234216 (FGFW-ND-000285, CAT I): The FortiGate device must only allow authorized administrators to view or
    change the device configuration, system files, and other files stored either in the device or on removable media
    (such as a flash drive).

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234216_only_allow_authorized_administrators_to_view.ref

    Administrators not in AUTHORIZED_ADMINS must not have access to System through their access profile (`set
    sysgrp` in `config system accprofile`).
    """
    # administrators the ISSM authorized to view or change the configuration: edit to match your site
    AUTHORIZED_ADMINS = ('admin',)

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

    def permission(admin, group, sub=''):
        """An administrator's access to a permission group of its access profile: none, read or read-write."""
        name = value(admin, 'accprofile')
        if name == 'super_admin':
            return 'read-write'
        profile = profiles.get(name)
        if profile is None:
            return 'read-write'  # profile not in the backup: assume full access
        level = value(profile, group, 'none')
        if level != 'custom':
            return level
        custom = profile['config'].get(f'{group}-permission', {'set': {}})
        levels = [value(custom, sub, 'none')] if sub else [value(custom, s) for s in custom['set']]
        return 'read-write' if 'read-write' in levels else 'read' if 'read' in levels else 'none'

    profiles = {name: p for block in sections('system accprofile') for name, p in block['edit'].items()}
    admins = {name: a for block in required('system admin') for name, a in block['edit'].items()}

    offending = [f"{name} ({value(admin, 'accprofile')})" for name, admin in admins.items()
                 if name not in AUTHORIZED_ADMINS and permission(admin, 'sysgrp') != 'none']
    assert not offending, \
        f"unauthorized administrators with access to System: {', '.join(offending)}"
