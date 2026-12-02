import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@high(
    name='rule_anta_verify_module_status',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_module='show module | json',
        show_module_power='show module power | json',
    ),
)
def rule_anta_verify_module_status(commands):
    """ANTA VerifyModuleStatus: operational status and power stability of all modules in a modular chassis.

    https://anta.arista.com/stable/api/tests/hardware/#anta.tests.hardware.VerifyModuleStatus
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

    MODULE_STATUSES = ['ok']  # accepted statuses for non-supervisor modules (linecards, switch cards, ...)
    SUPERVISOR_MODE = 'dual'  # 'single' or 'dual': must match the chassis

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            'cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyModuleStatus test is not supported on {model}')

    modules_details = eos_output(commands, 'show_module').get('modules', {})
    modules_power_details = eos_output(commands, 'show_module_power').get('modules', {})

    failures = []
    if SUPERVISOR_MODE == 'dual':
        prefix = 'Dual-Supervisor Mode'
        supervisor_slots = {'1', '2'}
        if not supervisor_slots.issubset(modules_details):
            raise AssertionError(f"{prefix} - Standby supervisor is missing")
        sup_statuses = {modules_details['1'].get('status'), modules_details['2'].get('status')}
        expected_statuses = {'active', 'standby'}
        if sup_statuses != expected_statuses:
            failures.append(f"{prefix} - Incorrect statuses - Expected: {'/'.join(sorted(expected_statuses))} "
                            f"Actual: {'/'.join(sorted(map(str, sup_statuses)))}")
    else:
        prefix = 'Single-Supervisor Mode'
        supervisor_slots = {'1'}
        if '1' not in modules_details:
            raise AssertionError(f"{prefix} - Active supervisor is missing")
        if (sup1_status := modules_details['1'].get('status')) != 'active':
            failures.append(f"{prefix} - Incorrect status - Expected: active Actual: {sup1_status}")

    for slot, module_data in modules_details.items():
        if slot in supervisor_slots:
            continue
        if (module_status := module_data.get('status')) not in MODULE_STATUSES:
            failures.append(f"{prefix} - Module: {slot} Model: {module_data.get('modelName')} - Invalid status - "
                            f"Expected: {', '.join(MODULE_STATUSES)} Actual: {module_status}")

    for slot, module_data in modules_power_details.items():
        for riser_slot, riser_data in module_data.get('risers', {}).items():
            if not riser_data.get('powerGood'):
                failures.append(f"{prefix} - Module: {slot} Riser {riser_slot} - Power is not stable")
    if failures:
        raise AssertionError('\n'.join(failures))
