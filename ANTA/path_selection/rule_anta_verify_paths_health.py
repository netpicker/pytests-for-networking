import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_paths_health',
    platform=['arista_eos'],
    commands=dict(
        show_path_selection_paths='show path-selection paths | json',
        show_version='show version | json',
    ),
)
def rule_anta_verify_paths_health(commands):
    """ANTA VerifyPathsHealth: All path-selection paths are IPsec established or resolved, telemetry active.

    https://anta.arista.com/stable/api/tests/path_selection/#anta.tests.path_selection.VerifyPathsHealth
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

    if (model := eos_output(commands, 'show_version').get('modelName')) in ("cEOSLab", "vEOS-lab"):
        pytest.skip(f'VerifyPathsHealth test is not supported on {model}')

    command_output = eos_output(commands, 'show_path_selection_paths').get("dpsPeers")

    # If no paths are configured for router path-selection, the test fails
    if not command_output:
        raise AssertionError("No path configured for router path-selection")

    failures = []
    # Check the state of each path
    for peer, peer_data in command_output.items():
        for group, group_data in peer_data.get("dpsGroups", {}).items():
            for path_data in group_data.get("dpsPaths", {}).values():
                path_state = path_data.get("state")
                session = path_data.get("dpsSessions", {}).get("0", {}).get("active")

                # If the path state of any path is not 'ipsecEstablished' or 'routeResolved', the test fails
                expected_state = ["ipsecEstablished", "routeResolved"]
                if path_state not in expected_state:
                    failures.append(f"Peer: {peer} Path Group: {group} - Invalid path state - "
                                    f"Expected: {', '.join(expected_state)} Actual: {path_state}")

                # If the telemetry state of any path is inactive, the test fails
                elif not session:
                    failures.append(f"Peer: {peer} Path Group {group} - Telemetry state inactive")
    if failures:
        raise AssertionError('\n'.join(failures))
