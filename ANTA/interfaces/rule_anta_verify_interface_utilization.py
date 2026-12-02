import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_interface_utilization',
    platform=['arista_eos'],
    commands=dict(
        show_interfaces_counters_rates='show interfaces counters rates | json',
        show_interfaces_status='show interfaces status | json',
    ),
)
def rule_anta_verify_interface_utilization(commands):
    """ANTA VerifyInterfaceUtilization: Interface utilization is below a threshold (full-duplex only).

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyInterfaceUtilization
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

    THRESHOLD = 75.0  # %
    INTERFACES = []  # interfaces to test; empty: all interfaces
    IGNORED_INTERFACES = []  # interfaces or interface types (e.g. 'Management') to ignore

    def ignored(interface):
        return interface in IGNORED_INTERFACES or re.match(r'[a-zA-Z-]*', interface)[0] in IGNORED_INTERFACES

    rates = eos_output(commands, 'show_interfaces_counters_rates').get('interfaces', {})
    statuses = eos_output(commands, 'show_interfaces_status').get('interfaceStatuses', {})

    failures = []
    for interface in INTERFACES or rates:
        if ignored(interface):
            continue
        intf_counters, intf_status = rates.get(interface), statuses.get(interface)
        if intf_counters is None or intf_status is None:
            failures.append(f"Interface: {interface} - Not found")
            continue
        if not (bandwidth := intf_status.get('bandwidth')):
            # ANTA only fails on user-provided interfaces, others are ignored
            if INTERFACES:
                failures.append(f"Interface: {interface} - "
                                f"Cannot get interface utilization due to null bandwidth value")
            continue
        # The utilization logic has been implemented for full-duplex interfaces only
        if (duplex := intf_status.get('duplex')) != 'duplexFull':
            failures.append(f"Interface: {interface} - Test not implemented for non-full-duplex interfaces - "
                            f"Expected: duplexFull Actual: {duplex}")
            continue
        if (usage := intf_counters.get('inBpsRate', 0) / bandwidth * 100) > THRESHOLD:
            failures.append(f"Interface: {interface} - Ingress traffic rate (BPS) exceeds threshold - "
                            f"Expected: <= {THRESHOLD}% Actual: {usage}%")
        if (usage := intf_counters.get('outBpsRate', 0) / bandwidth * 100) > THRESHOLD:
            failures.append(f"Interface: {interface} - Egress traffic rate (BPS) exceeds threshold - "
                            f"Expected: <= {THRESHOLD}% Actual: {usage}%")
    if failures:
        raise AssertionError('\n'.join(failures))
