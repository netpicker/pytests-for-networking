import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_isis_neighbor_state',
    platform=['arista_eos'],
    commands=dict(show_isis_neighbors='show isis neighbors vrf all | json'),
)
def rule_anta_verify_isis_neighbor_state(commands):
    """ANTA VerifyISISNeighborState: the health of IS-IS neighbors.

    https://anta.arista.com/stable/api/tests/routing.isis/#anta.tests.routing.isis.VerifyISISNeighborState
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

    CHECK_ALL_VRFS = False

    if not (vrfs := eos_output(commands, 'show_isis_neighbors').get('vrfs')):
        pytest.skip('IS-IS not configured')

    vrfs_to_check = vrfs if CHECK_ALL_VRFS else {'default': vrfs.get('default', {})}
    failures = []
    no_neighbor = True
    for vrf, vrf_data in vrfs_to_check.items():
        for isis_instance, instance_data in vrf_data.get('isisInstances', {}).items():
            if not (neighbors := instance_data.get('neighbors')):
                continue
            no_neighbor = False
            for neighbor in neighbors.values():
                for adj in neighbor.get('adjacencies', []):
                    if adj.get('state') != 'up':
                        failures.append(f"Instance: {isis_instance} VRF: {vrf} Interface: {adj.get('interfaceName')} - "
                                        f"Incorrect adjacency state - Expected: up Actual: {adj.get('state')}")
    if no_neighbor:
        pytest.skip('No IS-IS neighbor detected')
    if failures:
        raise AssertionError('\n'.join(failures))
