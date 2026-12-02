import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_flash_utilization',
    platform=['arista_eos'],
    commands=dict(show_version='show version | json', show_file_systems='show file systems | json'),
)
def rule_anta_verify_flash_utilization(commands):
    """ANTA VerifyFlashUtilization: Verifies the free space on the flash drive is sufficient.

    https://anta.arista.com/stable/api/tests/system/#anta.tests.system.VerifyFlashUtilization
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

    MAX_UTILIZATION = 70.0  # maximum allowed percentage of flash memory utilization

    model = eos_output(commands, 'show_version').get('modelName')
    if model in ('cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyFlashUtilization test is not supported on {model}')

    file_systems = eos_output(commands, 'show_file_systems').get('fileSystems', [])
    drive = next((fs for fs in file_systems if fs.get('prefix') == 'flash:'), None)
    if drive is None:
        raise AssertionError('Flash not found')
    free, size = int(drive['free']), int(drive['size'])
    if size == 0:
        raise AssertionError('Flash reported a size of 0')
    utilization = round(100 - (free / size) * 100, 2)
    if utilization > MAX_UTILIZATION:
        raise AssertionError(f"Flash utilization above threshold - Expected: <= {MAX_UTILIZATION}% "
                             f"Actual: {utilization}%")
