import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_file_system_utilization',
    platform=['arista_eos'],
    commands=dict(df='bash timeout 10 df -h'),
)
def rule_anta_verify_file_system_utilization(commands):
    """ANTA VerifyFileSystemUtilization: Verifies that no partition is utilizing more than 75% of its disk space.

    https://anta.arista.com/stable/api/tests/system/#anta.tests.system.VerifyFileSystemUtilization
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

    DISK_SPACE_THRESHOLD = 75  # maximum disk space utilization of a partition, in percent

    output = eos_output(commands, 'df', as_json=False)
    failures = []
    for line in output.split('\n')[1:]:
        fields = line.split()
        if 'loop' in line or len(fields) < 5 or not fields[4].rstrip('%').isdigit():
            continue
        if (percentage := int(fields[4].rstrip('%'))) > DISK_SPACE_THRESHOLD:
            failures.append(f"Mount point: {line} - Higher disk space utilization - "
                            f"Expected: {DISK_SPACE_THRESHOLD}% Actual: {percentage}%")
    if failures:
        raise AssertionError('\n'.join(failures))
