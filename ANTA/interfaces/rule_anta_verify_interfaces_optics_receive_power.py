import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_interfaces_optics_receive_power',
    platform=['arista_eos'],
    commands=dict(
        show_interfaces_transceiver_dom_thresholds='show interfaces transceiver dom thresholds | json',
        show_interfaces_description='show interfaces description | json',
        show_version='show version | json',
    ),
)
def rule_anta_verify_interfaces_optics_receive_power(commands):
    """ANTA VerifyInterfacesOpticsReceivePower: Optic receive power is above the low-alarm threshold + margin.

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyInterfacesOpticsReceivePower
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

    INTERFACES = []  # Ethernet interfaces to test; empty: all Ethernet interfaces with DOM support
    IGNORED_INTERFACES = []  # Ethernet interfaces to ignore
    FAILURE_MARGIN = 2  # dB: fail if receive power is weaker than the low-alarm threshold plus this margin
    IGNORE_SHUTDOWN_INTERFACES = False  # skip administratively shutdown interfaces
    NO_LIGHT_DBM = -30.0

    def ignored(interface):
        return interface in IGNORED_INTERFACES or re.match(r'[a-zA-Z-]*', interface)[0] in IGNORED_INTERFACES

    def get_value(dictionary, path):
        """Value at a dotted path, None if not found."""
        for key in path.split('.'):
            if not isinstance(dictionary, dict) or key not in dictionary:
                return None
            dictionary = dictionary[key]
        return dictionary

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            "cEOSLab", "vEOS-lab", "cEOSCloudLab", "vEOS"):
        pytest.skip(f'VerifyInterfacesOpticsReceivePower test is not supported on {model}')

    output = eos_output(commands, 'show_interfaces_transceiver_dom_thresholds').get('interfaces', {})
    int_descriptions = eos_output(commands, 'show_interfaces_description').get('interfaceDescriptions', {})

    failures = []
    interfaces_to_check = {}
    for intf_name in INTERFACES:
        if (intf_detail := output.get(intf_name)) is None:
            failures.append(f"Interface: {intf_name} - Optic not found")
            continue
        interfaces_to_check[intf_name] = intf_detail
    if not INTERFACES:
        interfaces_to_check = output

    for interface, int_data in interfaces_to_check.items():
        if ignored(interface):
            continue
        status = int_descriptions.get(interface, {}).get('interfaceStatus')
        if IGNORE_SHUTDOWN_INTERFACES and status == 'adminDown':
            continue
        if (rx_power_details := get_value(int_data, 'parameters.rxPower')) is None:
            if INTERFACES:
                failures.append(f"Interface: {interface} - Receive power details are not found (DOM not supported)")
            continue
        if (low_alarm_threshold := get_value(rx_power_details, 'threshold.lowAlarm')) is None:
            if INTERFACES:
                failures.append(f"Interface: {interface} - Threshold data is not available")
            continue
        for channel, rx_power_value in rx_power_details.get('channels', {}).items():
            effective_threshold = low_alarm_threshold + FAILURE_MARGIN
            is_receiving_light = rx_power_value != NO_LIGHT_DBM
            if is_receiving_light and rx_power_value < effective_threshold:
                failures.append(
                    f"Interface: {interface} Status: {status} Channel: {channel} Optic: {int_data.get('mediaType')} - "
                    f"Low receive power detected - Expected: >= {effective_threshold:.2f}dBm "
                    f"(Alarm: {low_alarm_threshold:.2f}dBm + Margin: {FAILURE_MARGIN}dBm) "
                    f"Actual: {rx_power_value:.2f}dBm")
    if failures:
        raise AssertionError('\n'.join(failures))
