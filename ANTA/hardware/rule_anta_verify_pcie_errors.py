import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@high(
    name='rule_anta_verify_pcie_errors',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_pci='show pci | json',
    ),
)
def rule_anta_verify_pcie_errors(commands):
    # Maximum allowed PCIe error counts
    """ANTA VerifyPCIeErrors: PCIe device error counters are below their thresholds.

    https://anta.arista.com/stable/api/tests/hardware/#anta.tests.hardware.VerifyPCIeErrors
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

    THRESHOLDS = {'correctable_errors': 0, 'non_fatal_errors': 0, 'fatal_errors': 0}

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            'cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyPCIeErrors test is not supported on {model}')

    counters = (
        ('correctable_errors', 'correctableErrors', 'Correctable errors'),
        ('non_fatal_errors', 'nonFatalErrors', 'Non-fatal errors'),
        ('fatal_errors', 'fatalErrors', 'Fatal errors'),
    )
    failures = []
    for pci_id, id_details in eos_output(commands, 'show_pci').get('pciIds', {}).items():
        for threshold_name, eapi_key, description in counters:
            if (actual := id_details.get(eapi_key, 0)) > (threshold := THRESHOLDS[threshold_name]):
                failures.append(f"PCI Name: {id_details.get('name')} PCI ID: {pci_id} - {description} above "
                                f"threshold - Expected: <= {threshold} Actual: {actual}")
    if failures:
        raise AssertionError('\n'.join(failures))
