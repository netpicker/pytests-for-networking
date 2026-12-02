import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_interfaces_ecn_counters',
    platform=['arista_eos'],
    commands=dict(
        show_qos_interfaces_ecn_counters_queue='show qos interfaces ecn counters queue | json',
        show_version='show version | json',
    ),
)
def rule_anta_verify_interfaces_ecn_counters(commands):
    """ANTA VerifyInterfacesECNCounters: ECN counters of all queues are below a threshold.

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyInterfacesECNCounters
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

    INTERFACES = []  # Ethernet/Management interfaces to test; empty: all interfaces
    IGNORED_INTERFACES = []  # Ethernet/Management interfaces to ignore
    COUNTERS_THRESHOLD = 0  # maximum acceptable number of ECN-marked packets

    def ignored(interface):
        return interface in IGNORED_INTERFACES or re.match(r'[a-zA-Z-]*', interface)[0] in IGNORED_INTERFACES

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            "cEOSLab", "vEOS-lab", "cEOSCloudLab", "vEOS"):
        pytest.skip(f'VerifyInterfacesECNCounters test is not supported on {model}')

    output = eos_output(commands, 'show_qos_interfaces_ecn_counters_queue').get('intfQueueCounters', {})

    failures = []
    interfaces_to_check = {}
    for intf_name in INTERFACES:
        if (intf_detail := output.get(intf_name)) is None:
            failures.append(f"Interface: {intf_name} - Not found")
            continue
        interfaces_to_check[intf_name] = intf_detail
    if not INTERFACES:
        interfaces_to_check = output

    for interface, interface_detail in interfaces_to_check.items():
        if ignored(interface):
            continue
        for queue, counter_value in interface_detail.get('queueCounters', {}).items():
            if counter_value == '-':
                # ECN not configured for this queue
                continue
            if int(counter_value) > COUNTERS_THRESHOLD:
                failures.append(f"Interface: {interface} Queue: {queue} - Counters above threshold - "
                                f"Expected: <= {COUNTERS_THRESHOLD} Actual: {counter_value}")
    if failures:
        raise AssertionError('\n'.join(failures))
