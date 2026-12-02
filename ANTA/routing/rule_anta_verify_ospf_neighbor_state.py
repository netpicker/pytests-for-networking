import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_ospf_neighbor_state',
    platform=['arista_eos'],
    commands=dict(show_ip_ospf_neighbor='show ip ospf neighbor | json'),
)
def rule_anta_verify_ospf_neighbor_state(commands):
    """ANTA VerifyOSPFNeighborState: all OSPF neighbors are in FULL state.

    https://anta.arista.com/stable/api/tests/routing.ospf/#anta.tests.routing.ospf.VerifyOSPFNeighborState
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

    if not (vrfs := eos_output(commands, 'show_ip_ospf_neighbor').get('vrfs')):
        pytest.skip('OSPF not configured')

    failures = []
    no_neighbor = True
    for vrf, vrf_data in vrfs.items():
        for instance, instance_data in vrf_data.get('instList', {}).items():
            if not (neighbors := instance_data.get('ospfNeighborEntries')):
                continue
            no_neighbor = False
            for neighbor in neighbors:
                if (state := neighbor.get('adjacencyState')) != 'full':
                    failures.append(f"Instance: {instance} VRF: {vrf} Neighbor ID: {neighbor.get('routerId')} - "
                                    f"Incorrect adjacency state - Expected: Full Actual: {state}")
    if no_neighbor:
        pytest.skip('No OSPF neighbor detected')
    if failures:
        raise AssertionError('\n'.join(failures))
