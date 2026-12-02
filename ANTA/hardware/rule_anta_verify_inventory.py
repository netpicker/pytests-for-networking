import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@high(
    name='rule_anta_verify_inventory',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_inventory='show inventory | json',
    ),
)
def rule_anta_verify_inventory(commands):
    # None: all slots of every component type must be populated. Otherwise a dict of component type
    # (power_supplies, fan_trays, fabric_cards, supervisors, line_cards) to a minimum count or 'all';
    # types left out are not checked. E.g. {'power_supplies': 2, 'fabric_cards': 'all'}
    """ANTA VerifyInventory: all power supply, fan tray, fabric, line card and supervisor slots are populated.

    https://anta.arista.com/stable/api/tests/hardware/#anta.tests.hardware.VerifyInventory
    """
    # EOS errors on which ANTA skips a test (command not supported on this hardware)
    UNSUPPORTED = (
        "not supported on this hardware platform",
        "Invalid input (at token 2: 'trident')",
        "Incomplete command (at token 4: 'drops')",
        "Invalid input (at token 2: 'fap')",
        "Invalid input (at token 2: 'sand')",
        "Invalid input (at token 1: 'supervisor-peer:/mnt/flash')",
        "Incomplete command (at token 1: 'module')",
        "Incomplete command (at token 1: 'ptp')",
    )
    # EOS errors on which ANTA fails a test
    KNOWN_EOS_ERRORS = (
        r"BGP inactive", r"VRF '.*' is not active", r".* does not support IP", r"IS-IS (.*) is disabled because: .*",
        r"No source interface .*", r".*controller\snot\sready.*", r"could not run command",
        r"There seem to be no power supplies connected.", r"IP Routing table for VRF .*",
    )

    def eos_output(commands, key, as_json=True):
        """Output of a declared command: parsed JSON (default) or text. Skips, fails or errors like ANTA."""
        cmd = commands._declared_commands[key]
        try:
            output = getattr(commands, key)
        except AttributeError:
            pytest.skip(f"no output of '{cmd}' yet: back up the device first")
        if output is None:
            raise RuntimeError(f"ANTA error: '{cmd}' failed on the device")
        output = str(output).strip()
        if any(error in output for error in UNSUPPORTED):
            pytest.skip(f"'{cmd}' is not supported on this device")
        if output.startswith('%') and any(re.search(error, output) for error in KNOWN_EOS_ERRORS):
            raise AssertionError(f"'{cmd}' failed: {output}")
        if not as_json:
            if output.startswith('% '):
                raise RuntimeError(f"ANTA error: '{cmd}' failed: {output[:300]}")
            return output
        try:
            return json.loads(output)
        except ValueError:
            raise RuntimeError(f"ANTA error: '{cmd}' returned no JSON: {output[:300]}") from None

    REQUIREMENTS = None

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            'cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyInventory test is not supported on {model}')

    output = eos_output(commands, 'show_inventory')
    inventory = {component_type: {'installed': 0, 'not_inserted': [], 'unidentified': []} for component_type in (
        'power_supplies', 'fan_trays', 'fabric_cards', 'supervisors', 'line_cards')}

    def card_type(slot):
        for prefix, component_type in (('Fabric', 'fabric_cards'), ('Supervisor', 'supervisors'),
                                       ('Linecard', 'line_cards')):
            if slot.startswith(prefix):
                return component_type
        return None

    slot_sources = (
        (output.get('powerSupplySlots', {}), 'name', lambda slot: 'power_supplies'),
        (output.get('fanTraySlots', {}), 'name', lambda slot: 'fan_trays'),
        (output.get('cardSlots', {}), 'modelName', card_type),
    )
    for slots, name_key, get_type in slot_sources:
        for slot, details in slots.items():
            if not (component_type := get_type(slot)):
                continue
            entry = inventory[component_type]
            slot_name = f"Slot{slot}" if component_type in ('power_supplies', 'fan_trays') else slot
            if not (component_name := details.get(name_key)):
                entry['unidentified'].append(slot_name)
            elif 'Not Inserted' in component_name:
                entry['not_inserted'].append(slot_name)
            else:
                entry['installed'] += 1

    failures = []
    for component_type, component_data in inventory.items():
        requirement = (REQUIREMENTS or {}).get(component_type)
        if REQUIREMENTS is not None and not requirement:
            continue
        label = component_type.replace('_', ' ').title()
        if REQUIREMENTS is None or requirement == 'all':
            failures.extend(f"{label} - {slot} not inserted" for slot in component_data['not_inserted'])
            failures.extend(f"{label} - {slot} unidentified component" for slot in component_data['unidentified'])
        elif isinstance(requirement, int) and (installed_count := component_data['installed']) < requirement:
            failures.append(f"{label} - Count mismatch - Expected: >= {requirement} Actual: {installed_count}")
    if failures:
        raise AssertionError('\n'.join(failures))
