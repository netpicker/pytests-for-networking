import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_interfaces_ber',
    platform=['arista_eos'],
    commands=dict(
        show_interfaces_phy_detail='show interfaces phy detail | json',
        show_interfaces_description='show interfaces description | json',
        show_version='show version | json',
    ),
)
def rule_anta_verify_interfaces_ber(commands):
    """ANTA VerifyInterfacesBER: Pre-FEC bit error rate (BER) and no uncorrected FEC codewords.

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyInterfacesBER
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

    INTERFACES = []  # Ethernet interfaces to test; empty: all Ethernet interfaces with PHY details
    IGNORED_INTERFACES = []  # Ethernet interfaces to ignore
    MAX_BER_THRESHOLD = 1e-7  # maximum acceptable pre-FEC BER
    FAIL_ON_UNCORRECTED_CODEWORDS = True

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
        pytest.skip(f'VerifyInterfacesBER test is not supported on {model}')

    output = eos_output(commands, 'show_interfaces_phy_detail').get('interfacePhyStatuses', {})
    intf_descriptions = eos_output(commands, 'show_interfaces_description').get('interfaceDescriptions', {})

    failures = []
    interfaces_to_check = {}
    for intf_name in INTERFACES:
        if (intf_detail := output.get(intf_name)) is None:
            failures.append(f"Interface: {intf_name} - Not found")
            continue
        interfaces_to_check[intf_name] = intf_detail
    if not INTERFACES:
        interfaces_to_check = output

    for interface, data in interfaces_to_check.items():
        if ignored(interface):
            continue
        intf_description = intf_descriptions.get(interface, {}).get('description')
        description_str = f" Description: {intf_description}" if intf_description else ""
        for phy_status in data.get('phyStatuses', []):
            actual_ber_value = get_value(phy_status, 'preFecBer.value')
            fec_corrected_value = get_value(phy_status, 'fec.correctedCodewords.value')
            fec_uncorrected_value = get_value(phy_status, 'fec.uncorrectedCodewords.value')
            # Skip PHYs without pre-FEC BER or FEC details
            if any(x is None for x in [actual_ber_value, fec_corrected_value, fec_uncorrected_value]):
                continue
            if FAIL_ON_UNCORRECTED_CODEWORDS and fec_uncorrected_value > 0:
                failures.append(f"Interface: {interface}{description_str} - Uncorrected FEC codewords detected - "
                                f"Expected: 0 Actual: {fec_uncorrected_value}")
            if actual_ber_value > MAX_BER_THRESHOLD:
                failures.append(f"Interface: {interface}{description_str} FEC Corrected: {fec_corrected_value} "
                                f"FEC Uncorrected: {fec_uncorrected_value} - BER above threshold - "
                                f"Expected: <= {MAX_BER_THRESHOLD:.2e} Actual: {actual_ber_value:.2e}")
    if failures:
        raise AssertionError('\n'.join(failures))
