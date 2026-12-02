import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_hardware_capacity_utilization',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_hardware_capacity_alert_threshold='show hardware capacity alert threshold | json',
        # 'exceed 90' is CAPACITY_UTILIZATION_THRESHOLD: change both together
        show_hardware_capacity_utilization='show hardware capacity utilization percent exceed 90 | json',
    ),
)
def rule_anta_verify_hardware_capacity_utilization(commands):
    """ANTA VerifyHardwareCapacityUtilization: hardware table utilization is below the alert threshold.

    https://anta.arista.com/stable/api/tests/hardware/#anta.tests.hardware.VerifyHardwareCapacityUtilization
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

    CAPACITY_UTILIZATION_THRESHOLD = 90  # percent, must match 'exceed 90' in the command above
    STRICT_MODE = False  # True: check all tables, False: only tables with a configured threshold alert

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            'cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyHardwareCapacityUtilization test is not supported on {model}')

    alert_output = eos_output(commands, 'show_hardware_capacity_alert_threshold')
    utilization_output = eos_output(commands, 'show_hardware_capacity_utilization')

    def failure_message(entry):
        prefix_msg = f"Table: {entry.get('table')}"
        if chip := entry.get('chip'):
            prefix_msg += f" Chip: {chip}"
        if feature := entry.get('feature'):
            prefix_msg += f" Feature: {feature}"
        return (f"{prefix_msg} - Capacity above threshold - Expected: < {float(CAPACITY_UTILIZATION_THRESHOLD)}% "
                f"Actual: {entry.get('usedPercent')}%")

    alert_tables = set(alert_output.get('thresholds', {}))
    failures = []
    for entry in utilization_output.get('tables') or []:
        table, feature = entry.get('table'), entry.get('feature')
        if STRICT_MODE or (f"{table}-{feature}" if feature else table) in alert_tables:
            failures.append(failure_message(entry))
    if failures:
        raise AssertionError('\n'.join(failures))
