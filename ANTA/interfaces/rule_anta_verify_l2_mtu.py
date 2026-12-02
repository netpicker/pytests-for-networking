import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_l2_mtu',
    platform=['arista_eos'],
    commands=dict(show_interfaces='show interfaces | json'),
)
def rule_anta_verify_l2_mtu(commands):
    """ANTA VerifyL2MTU: L2 MTU of bridged interfaces is correct.

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyL2MTU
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

    MTU = 9214  # expected L2 MTU on all non-ignored bridged interfaces
    # interfaces or interface types to ignore; takes precedence over SPECIFIC_MTU
    IGNORED_INTERFACES = [
        "Dps", "Fabric", "Loopback", "Management", "Recirc-Channel", "Tunnel", "Vlan", "Vxlan",
    ]
    SPECIFIC_MTU = {}  # interface-specific expected MTU, e.g. {'Ethernet10': 1500}

    def ignored(interface):
        return interface in IGNORED_INTERFACES or re.match(r'[a-zA-Z-]*', interface)[0] in IGNORED_INTERFACES

    interfaces = eos_output(commands, 'show_interfaces').get('interfaces', {})

    failures = []
    for interface, details in interfaces.items():
        if ignored(interface) or details.get('forwardingModel') != 'bridged':
            continue
        expected_mtu = SPECIFIC_MTU.get(interface, MTU)
        if (actual_mtu := details.get('mtu')) != expected_mtu:
            failures.append(f"Interface: {interface} - Incorrect MTU - Expected: {expected_mtu} Actual: {actual_mtu}")
    if failures:
        raise AssertionError('\n'.join(failures))
