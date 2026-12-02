import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_field_notice44_resolution',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_version_detail='show version detail | json',
    ),
)
def rule_anta_verify_field_notice44_resolution(commands):
    """ANTA VerifyFieldNotice44Resolution: device uses an Aboot version that fixes Field Notice 44.

    https://anta.arista.com/stable/api/tests/field_notices/#anta.tests.field_notices.VerifyFieldNotice44Resolution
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
        pytest.skip(f'VerifyFieldNotice44Resolution test is not supported on {model}')

    output = eos_output(commands, 'show_version_detail')
    devices = [
        "DCS-7010T-48", "DCS-7010T-48-DC", "DCS-7050TX-48", "DCS-7050TX-64", "DCS-7050TX-72", "DCS-7050TX-72Q",
        "DCS-7050TX-96", "DCS-7050TX2-128", "DCS-7050SX-64", "DCS-7050SX-72", "DCS-7050SX-72Q", "DCS-7050SX2-72Q",
        "DCS-7050SX-96", "DCS-7050SX2-128", "DCS-7050QX-32S", "DCS-7050QX2-32S", "DCS-7050SX3-48YC12",
        "DCS-7050CX3-32S", "DCS-7060CX-32S", "DCS-7060CX2-32S", "DCS-7060SX2-48YC6", "DCS-7160-48YC6",
        "DCS-7160-48TC6", "DCS-7160-32CQ", "DCS-7280SE-64", "DCS-7280SE-68", "DCS-7280SE-72", "DCS-7150SC-24-CLD",
        "DCS-7150SC-64-CLD", "DCS-7020TR-48", "DCS-7020TRA-48", "DCS-7020SR-24C2", "DCS-7020SRG-24C2",
        "DCS-7280TR-48C6", "DCS-7280TRA-48C6", "DCS-7280SR-48C6", "DCS-7280SRA-48C6", "DCS-7280SRAM-48C6",
        "DCS-7280SR2K-48C6", "DCS-7280SR2-48YC6", "DCS-7280SR2A-48YC6", "DCS-7280SRM-40CX2", "DCS-7280QR-C36",
        "DCS-7280QRA-C36S",
    ]
    variants = ["-SSD-F", "-SSD-R", "-M-F", "-M-R", "-F", "-R"]

    model = output.get('modelName', '')
    for variant in variants:
        model = model.replace(variant, "")
    if model not in devices:
        pytest.skip("Device is not impacted by FN044")

    for component in output.get('details', {}).get('components', []):
        if component.get('name') == "Aboot":
            try:
                aboot_version = component['version'].split("-")[2]
            except (KeyError, IndexError):
                raise RuntimeError(f"ANTA error: unexpected Aboot version {component.get('version')}") from None
            break
    else:
        raise AssertionError("Aboot component not found")

    def patch(version):
        try:
            return int(version.split(".")[2])
        except (IndexError, ValueError):
            raise RuntimeError(f"ANTA error: unexpected Aboot version {version}") from None

    incorrect_aboot_version = (
        (aboot_version.startswith("4.0.") and patch(aboot_version) < 7)
        or (aboot_version.startswith("4.1.") and patch(aboot_version) < 1)
        or (aboot_version.startswith("6.0.") and patch(aboot_version) < 9)
        or (aboot_version.startswith("6.1.") and patch(aboot_version) < 7)
    )
    if incorrect_aboot_version:
        raise AssertionError(f"Device is running incorrect version of aboot {aboot_version}")
