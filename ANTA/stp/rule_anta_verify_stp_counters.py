import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_stp_counters',
    platform=['arista_eos'],
    commands=dict(show_stp_counters='show spanning-tree counters | json'),
)
def rule_anta_verify_stp_counters(commands):
    """ANTA VerifySTPCounters: there are no errors in STP BPDU packets.

    https://anta.arista.com/stable/api/tests/stp/#anta.tests.stp.VerifySTPCounters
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

    INTERFACES = None  # e.g. ['Ethernet10', 'Ethernet12']; None = all interfaces
    IGNORED_INTERFACES = None  # interfaces or interface types, e.g. ['Vxlan1', 'Loopback']

    def is_ignored(interface):
        prefix = re.findall(r'^[a-zA-Z-]+', interface)
        return bool(IGNORED_INTERFACES) and (interface in IGNORED_INTERFACES
                                             or bool(prefix) and prefix[0] in IGNORED_INTERFACES)

    all_counters = eos_output(commands, 'show_stp_counters').get('interfaces', {})
    failures = []
    for interface in INTERFACES or all_counters.keys():
        if is_ignored(interface):
            continue
        if (counters := all_counters.get(interface)) is None:
            failures.append(f"Interface: {interface} - Not found")
            continue
        if (tagged := counters.get('bpduTaggedError', 0)) != 0:
            failures.append(f"Interface: {interface} - STP BPDU packet tagged errors count mismatch - "
                            f"Expected: 0 Actual: {tagged}")
        if (other := counters.get('bpduOtherError', 0)) != 0:
            failures.append(f"Interface: {interface} - STP BPDU packet other errors count mismatch - "
                            f"Expected: 0 Actual: {other}")
    if failures:
        raise AssertionError('\n'.join(failures))
