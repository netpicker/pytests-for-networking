import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_storm_control_drops',
    platform=['arista_eos'],
    commands=dict(
        show_storm_control='show storm-control | json',
        show_version='show version | json',
    ),
)
def rule_anta_verify_storm_control_drops(commands):
    """ANTA VerifyStormControlDrops: No interface storm-control drop counters.

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyStormControlDrops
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

    INTERFACES = []  # interfaces to test; empty: all interfaces
    IGNORED_INTERFACES = []  # interfaces or interface types (e.g. 'Management') to ignore

    def ignored(interface):
        return interface in IGNORED_INTERFACES or re.match(r'[a-zA-Z-]*', interface)[0] in IGNORED_INTERFACES

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            "cEOSLab", "vEOS-lab", "cEOSCloudLab", "vEOS"):
        pytest.skip(f'VerifyStormControlDrops test is not supported on {model}')

    storm_control = eos_output(commands, 'show_storm_control').get('interfaces', {})

    failures = []
    for interface in INTERFACES or storm_control:
        if ignored(interface):
            continue
        if (intf_details := storm_control.get(interface)) is None:
            failures.append(f"Interface: {interface} - Not found")
            continue
        for traffic_type, traffic_type_dict in intf_details.get('trafficTypes', {}).items():
            if traffic_type_dict.get('drop', 0) != 0:
                failures.append(f"Interface: {interface} - Non-zero storm-control drop counter(s) - "
                                f"{traffic_type}: {traffic_type_dict['drop']}")
    if failures:
        raise AssertionError('\n'.join(failures))
