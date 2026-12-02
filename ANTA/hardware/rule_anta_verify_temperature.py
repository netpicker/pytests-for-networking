import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@high(
    name='rule_anta_verify_temperature',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_system_environment_temperature='show system environment temperature | json',
    ),
)
def rule_anta_verify_temperature(commands):
    """ANTA VerifyTemperature: device temperature is within acceptable limits.

    https://anta.arista.com/stable/api/tests/hardware/#anta.tests.hardware.VerifyTemperature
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

    CHECK_TEMP_SENSORS = False  # also verify hardware status and temperature of each sensor
    FAILURE_MARGIN = 5  # °C below the overheat threshold at which a sensor fails

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            'cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyTemperature test is not supported on {model}')

    output = eos_output(commands, 'show_system_environment_temperature')
    failures = []
    if (temperature_status := output.get('systemStatus', '')) != 'temperatureOk':
        failures.append(f"Device temperature exceeds acceptable limits - Expected: temperatureOk "
                        f"Actual: {temperature_status}")

    if CHECK_TEMP_SENSORS:
        temp_sensors = list(output.get('tempSensors', []))
        for power_supply in output.get('powerSupplySlots', []):
            temp_sensors.extend(power_supply.get('tempSensors', []))
        for card_slot in output.get('cardSlots', []):
            temp_sensors.extend(card_slot.get('tempSensors', []))

        for sensor in temp_sensors:
            # Account for PhyAlaska chips that don't give current temp in 7020TR
            if 'PhyAlaska' in (sensor_desc := sensor.get('description', '')):
                continue
            if sensor.get('hwStatus') != 'ok':
                failures.append(f"Sensor: {sensor.get('name')} Description: {sensor_desc} - Invalid hardware status - "
                                f"Expected: ok Actual: {sensor.get('hwStatus')}")
                continue
            overheat_threshold = sensor['overheatThreshold']
            effective_threshold = overheat_threshold - FAILURE_MARGIN
            if (act_temp := sensor['currentTemperature']) > effective_threshold:
                failures.append(
                    f"Sensor: {sensor.get('name')} Description: {sensor_desc} - Temperature is getting high - "
                    f"Expected: <= {effective_threshold:.2f}°C (Overheat: {overheat_threshold:.2f}°C - "
                    f"Margin: {FAILURE_MARGIN}°C) Actual: {act_temp:.2f}°C"
                )
    if failures:
        raise AssertionError('\n'.join(failures))
