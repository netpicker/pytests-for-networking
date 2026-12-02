import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@high(
    name='rule_anta_verify_mlag_status',
    platform=['arista_eos'],
    commands=dict(show_mlag='show mlag | json'),
)
def rule_anta_verify_mlag_status(commands):
    """ANTA VerifyMlagStatus: MLAG is active, negotiation connected, peer link and local interface up.

    https://anta.arista.com/stable/api/tests/mlag/#anta.tests.mlag.VerifyMlagStatus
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

    mlag = eos_output(commands, 'show_mlag')
    if mlag['state'] == 'disabled':
        pytest.skip('MLAG is disabled')

    failures = []
    if (neg_status := mlag['negStatus']) != 'connected':
        failures.append(f"MLAG negotiation status mismatch - Expected: connected Actual: {neg_status}")
    if (intf_state := mlag['localIntfStatus']) != 'up':
        failures.append(f"Operational state of the MLAG local interface is not correct - "
                        f"Expected: up Actual: {intf_state}")
    if (peer_link_state := mlag['peerLinkStatus']) != 'up':
        failures.append(f"Operational state of the MLAG peer link is not correct - "
                        f"Expected: up Actual: {peer_link_state}")
    if failures:
        raise AssertionError('\n'.join(failures))
