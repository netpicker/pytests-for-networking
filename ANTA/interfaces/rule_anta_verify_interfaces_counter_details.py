import json
import re
from datetime import datetime, timezone

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_interfaces_counter_details',
    platform=['arista_eos'],
    commands=dict(show_interfaces='show interfaces | json'),
)
def rule_anta_verify_interfaces_counter_details(commands):
    """ANTA VerifyInterfacesCounterDetails: Physical interface counters and link status changes.

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyInterfacesCounterDetails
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

    INTERFACES = []  # Ethernet/Management interfaces to test; empty: all Ethernet/Management interfaces
    IGNORED_INTERFACES = []  # Ethernet/Management interfaces to ignore
    COUNTERS_THRESHOLD = 0  # maximum acceptable value for each counter
    LINK_STATUS_CHANGES_THRESHOLD = 100  # maximum acceptable number of link status changes

    def ignored(interface):
        return interface in IGNORED_INTERFACES or re.match(r'[a-zA-Z-]*', interface)[0] in IGNORED_INTERFACES

    def get_value(dictionary, path):
        """Value at a dotted path, None if not found."""
        for key in path.split('.'):
            if not isinstance(dictionary, dict) or key not in dictionary:
                return None
            dictionary = dictionary[key]
        return dictionary

    def time_ago(timestamp):
        delta = datetime.now(timezone.utc) - datetime.fromtimestamp(timestamp, tz=timezone.utc)
        if delta.days > 0:
            return f"{delta.days} day{'s' if delta.days > 1 else ''}"
        hours, remainder = divmod(delta.seconds, 3600)
        minutes = remainder // 60
        hour_str = f"{hours} hour{'s' if hours > 1 else ''}"
        minute_str = f"{minutes} minute{'s' if minutes > 1 else ''}"
        if hours > 0:
            return f"{hour_str} and {minute_str}" if minutes > 0 else hour_str
        return minute_str if minutes > 0 else "less than a minute"

    counters_to_verify = {
        'inDiscards': 'Input discards',
        'outDiscards': 'Output discards',
        'totalInErrors': 'Input errors',
        'totalOutErrors': 'Output errors',
        'inputErrorsDetail.runtFrames': 'Runt frames',
        'inputErrorsDetail.giantFrames': 'Giant frames',
        'inputErrorsDetail.fcsErrors': 'CRC errors',
        'inputErrorsDetail.alignmentErrors': 'Alignment errors',
        'inputErrorsDetail.symbolErrors': 'Symbol errors',
        'outputErrorsDetail.collisions': 'Collisions',
        'outputErrorsDetail.lateCollisions': 'Late collisions',
        'outputErrorsDetail.deferredTransmissions': 'Deferred transmissions',
    }
    output = eos_output(commands, 'show_interfaces').get('interfaces', {})

    failures = []
    interfaces_to_check = {}
    for intf_name in INTERFACES:
        if (intf_detail := output.get(intf_name)) is None:
            failures.append(f"Interface: {intf_name} - Not found")
            continue
        interfaces_to_check[intf_name] = intf_detail
    if not INTERFACES:
        interfaces_to_check = output

    for interface, intf_details in interfaces_to_check.items():
        if ignored(interface):
            continue
        # Skip subinterfaces and interfaces other than EthernetX or ManagementX
        if re.fullmatch(r'^(Ethernet|Management)\d+(?:/\d+){0,2}$', interface) is None:
            continue
        if not (interface_counters := intf_details.get('interfaceCounters', {})):
            continue

        summary = f"Interface: {interface}"
        interface_is_up = (intf_details.get('lineProtocolStatus') == 'up'
                           and intf_details.get('interfaceStatus') == 'connected')
        if intf_description := intf_details.get('description'):
            summary += f" Description: {intf_description}"
        if (intf_timestamp := intf_details.get('lastStatusChangeTimestamp')) is not None:
            summary += f"{' Uptime' if interface_is_up else ' Downtime'}: {time_ago(intf_timestamp)}"

        if (act_link_status_changes := interface_counters.get('linkStatusChanges', 0)) > LINK_STATUS_CHANGES_THRESHOLD:
            failures.append(f"{summary} - Link status changes above threshold - "
                            f"Expected: <= {LINK_STATUS_CHANGES_THRESHOLD} Actual: {act_link_status_changes}")

        for counter_key, counter_name in counters_to_verify.items():
            if (counter_value := get_value(interface_counters, counter_key)) is None:
                failures.append(f"{summary} - {counter_name} not found")
                continue
            if counter_value > COUNTERS_THRESHOLD:
                failures.append(f"{summary} - {counter_name} above threshold - "
                                f"Expected: <= {COUNTERS_THRESHOLD} Actual: {counter_value}")
    if failures:
        raise AssertionError('\n'.join(failures))
