import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_maintenance',
    platform=['arista_eos'],
    commands=dict(show_maintenance='show maintenance | json'),
)
def rule_anta_verify_maintenance(commands):
    """ANTA VerifyMaintenance: Verifies that the device is not currently under or entering maintenance.

    https://anta.arista.com/stable/api/tests/system/#anta.tests.system.VerifyMaintenance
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

    units = eos_output(commands, 'show_maintenance').get('units')
    if not units:
        return
    units_under_maintenance = [unit for unit, info in units.items() if info.get('state') == 'underMaintenance']
    units_entering_maintenance = [unit for unit, info in units.items() if info.get('state') == 'maintenanceModeEnter']
    causes = set()
    for info in units.values():
        if info.get('adminState') == 'underMaintenance':
            causes.add('Quiesce is configured')
        if info.get('onBootMaintenance'):
            causes.add('On-boot maintenance is configured')
        if info.get('intfsViolatingTrafficThreshold'):
            causes.add('Interface traffic threshold violation')

    failures = []
    if units_under_maintenance:
        failures.append(f"Units under maintenance: '{', '.join(units_under_maintenance)}'")
    if units_entering_maintenance:
        failures.append(f"Units entering maintenance: '{', '.join(units_entering_maintenance)}'")
    if causes:
        failures.append(f"Possible causes: '{', '.join(sorted(causes))}'")
    if failures:
        raise AssertionError('\n'.join(failures))
