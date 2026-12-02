import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_adverse_drops',
    platform=['arista_eos'],
    commands=dict(
        show_version='show version | json',
        show_hardware_counter_drop_rates='show hardware counter drop rates | json',
        show_platform_fap_mapping='show platform fap mapping | json',
        show_interfaces_counters_errors='show interfaces counters errors | json',
    ),
)
def rule_anta_verify_adverse_drops(commands):
    # Maximum allowed adverse drops per period
    """ANTA VerifyAdverseDrops: no adverse drops exceeding defined thresholds (7280R/7500R/7800R/7700R).

    https://anta.arista.com/stable/api/tests/hardware/#anta.tests.hardware.VerifyAdverseDrops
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

    THRESHOLDS = {'minute': 0, 'ten_minute': 0, 'hour': 0, 'day': 0, 'week': 0}
    # If False, do not fail on ReassemblyErrors when the same FAP reports FCS errors on one of its interfaces
    ALWAYS_FAIL_ON_REASSEMBLY_ERRORS = True

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            'cEOSLab', 'vEOS-lab', 'cEOSCloudLab', 'vEOS'):
        pytest.skip(f'VerifyAdverseDrops test is not supported on {model}')

    periods = (
        ('minute', 'dropInLastMinute', 'Last minute'),
        ('ten_minute', 'dropInLastTenMinute', 'Last 10 minutes'),
        ('hour', 'dropInLastOneHour', 'Last hour'),
        ('day', 'dropInLastOneDay', 'Last day'),
        ('week', 'dropInLastOneWeek', 'Last week'),
    )
    drop_rates = eos_output(commands, 'show_hardware_counter_drop_rates')
    fap_mapping = eos_output(commands, 'show_platform_fap_mapping')
    error_counters = eos_output(commands, 'show_interfaces_counters_errors')

    interfaces_with_errors = {
        intf for intf, counters in error_counters.get('interfaceErrorCounters', {}).items()
        if counters.get('fcsErrors', 0) > 0
    }
    faps_with_errors = set()
    for fap in fap_mapping.get('aradMappings', []):
        for port_mapping in fap.get('portMappings', {}).values():
            interface = port_mapping.get('interface', '')
            if interface.startswith('Ethernet') and interface in interfaces_with_errors:
                faps_with_errors.add(fap.get('fapName'))

    failures = []
    for fap_name, fap_data in drop_rates.get('dropEvents', {}).items():
        for drop_event in fap_data.get('dropEvent', []):
            if drop_event.get('counterType') != 'Adverse' or drop_event.get('dropCount', 0) == 0:
                continue
            if (drop_event.get('counterName') == 'ReassemblyErrors' and not ALWAYS_FAIL_ON_REASSEMBLY_ERRORS
                    and fap_name in faps_with_errors):
                continue
            for threshold_name, eapi_key, period in periods:
                if eapi_key not in drop_event:
                    continue
                if (actual := drop_event[eapi_key]) > (threshold := THRESHOLDS[threshold_name]):
                    failures.append(f"FAP: {fap_name} Counter: {drop_event.get('counterName')} - {period} rate above "
                                    f"threshold - Expected: <= {threshold} Actual: {actual}")
    if failures:
        raise AssertionError('\n'.join(failures))
