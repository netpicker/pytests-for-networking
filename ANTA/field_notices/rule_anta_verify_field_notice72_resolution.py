import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_field_notice72_resolution',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_version_detail='show version detail | json',
    ),
)
def rule_anta_verify_field_notice72_resolution(commands):
    """ANTA VerifyFieldNotice72Resolution: device is not exposed to Field Notice 72, or it is mitigated.

    https://anta.arista.com/stable/api/tests/field_notices/#anta.tests.field_notices.VerifyFieldNotice72Resolution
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

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            'cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyFieldNotice72Resolution test is not supported on {model}')

    output = eos_output(commands, 'show_version_detail')
    devices = ["DCS-7280SR3-48YC8", "DCS-7280SR3K-48YC8"]
    variants = ["-SSD-F", "-SSD-R", "-M-F", "-M-R", "-F", "-R"]
    model = output.get('modelName', '')
    for variant in variants:
        model = model.replace(variant, "")
    if model not in devices:
        pytest.skip("Platform is not impacted by FN072")

    serial = output.get('serialNumber', '')
    if "JPE" not in serial and "JAS" not in serial:
        pytest.skip("Device not exposed")
    try:
        number = int(serial[3:7])
    except ValueError:
        raise RuntimeError(f"ANTA error: unexpected serial number {serial}") from None

    if model == "DCS-7280SR3-48YC8" and "JPE" in serial and number >= 2131:
        pytest.skip("Device not exposed")
    if model == "DCS-7280SR3-48YC8" and "JAS" in serial and number >= 2041:
        pytest.skip("Device not exposed")
    if model == "DCS-7280SR3K-48YC8" and "JPE" in serial and number >= 2134:
        pytest.skip("Device not exposed")
    if model == "DCS-7280SR3K-48YC8" and "JAS" in serial and number >= 2041:
        pytest.skip("Device not exposed")

    for entry in output.get('details', {}).get('components', []):
        if entry.get('name') == "FixedSystemvrm1":
            if int(entry['version']) < 7:
                raise AssertionError("Device is exposed to FN72")
            return  # FN72 is mitigated
    raise AssertionError("Error in running test - Component FixedSystemvrm1 not found in 'show version'")
