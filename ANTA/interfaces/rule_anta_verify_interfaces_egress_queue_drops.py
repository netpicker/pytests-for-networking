import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_interfaces_egress_queue_drops',
    platform=['arista_eos'],
    commands=dict(
        show_interfaces_counters_queue_detail='show interfaces counters queue detail | json',
        show_version='show version | json',
    ),
)
def rule_anta_verify_interfaces_egress_queue_drops(commands):
    """ANTA VerifyInterfacesEgressQueueDrops: Interface egress queue drop counters.

    https://anta.arista.com/stable/api/tests/interfaces/#anta.tests.interfaces.VerifyInterfacesEgressQueueDrops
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

    INTERFACES = []  # Ethernet interfaces to test; empty: all interfaces
    IGNORED_INTERFACES = []  # Ethernet interfaces to ignore
    TRAFFIC_CLASSES = []  # traffic classes to test, e.g. ['TC0', 'TC3']; empty: all traffic classes
    QUEUE_TYPES = ['unicast', 'multicast']
    DROP_PRECEDENCES = ['DP0']
    PACKET_DROP_THRESHOLD = 0

    def ignored(interface):
        return interface in IGNORED_INTERFACES or re.match(r'[a-zA-Z-]*', interface)[0] in IGNORED_INTERFACES

    def get_value_by_range_key(dictionary, key):
        """Exact key, or a range key like 'TC1-5' that contains `key`."""
        if key in dictionary:
            return dictionary[key]
        if match := re.match(r'([a-zA-Z]+)(\d+)', key):
            prefix, number = match[1], int(match[2])
            for item, detail in dictionary.items():
                if (key_match := re.match(rf'({prefix})(\d+)-(\d+)', item)) and \
                        int(key_match[2]) <= number <= int(key_match[3]):
                    return detail
        return None

    if (model := eos_output(commands, 'show_version').get('modelName')) in (
            "cEOSLab", "vEOS-lab"):
        pytest.skip(f'VerifyInterfacesEgressQueueDrops test is not supported on {model}')

    output = eos_output(commands, 'show_interfaces_counters_queue_detail')
    output = output.get('egressQueueCounters', {}).get('interfaces', {})

    failures = []
    interfaces_to_check = {}
    for intf_name in INTERFACES:
        if (intf_detail := output.get(intf_name)) is None:
            failures.append(f"Interface: {intf_name} - Not found")
            continue
        interfaces_to_check[intf_name] = intf_detail
    if not INTERFACES:
        interfaces_to_check = output

    for interface, details in interfaces_to_check.items():
        if ignored(interface):
            continue
        for queue_type in QUEUE_TYPES:
            type_to_lookup = 'ucastQueues' if queue_type == 'unicast' else 'mcastQueues'
            traffic_classes = details.get(type_to_lookup, {}).get('trafficClasses', {})
            traffic_classes_to_check = {}
            for tc_name in TRAFFIC_CLASSES:
                if (tc_detail := get_value_by_range_key(traffic_classes, tc_name)) is None:
                    failures.append(f"Interface: {interface} Queue Type: {queue_type} Traffic Class: {tc_name} - "
                                    f"Not found")
                    continue
                traffic_classes_to_check[tc_name] = tc_detail
            if not TRAFFIC_CLASSES:
                traffic_classes_to_check = traffic_classes

            for traffic_class, tc_detail in traffic_classes_to_check.items():
                for drop_precedence in DROP_PRECEDENCES:
                    prefix = (f"Interface: {interface} Traffic Class: {traffic_class} Queue Type: {queue_type} "
                              f"Drop Precedence: {drop_precedence}")
                    dp_details = get_value_by_range_key(tc_detail.get('dropPrecedences', {}), drop_precedence)
                    if dp_details is None:
                        failures.append(f"{prefix} - Not found")
                        continue
                    if (dropped_packets := dp_details.get('droppedPackets', 0)) > PACKET_DROP_THRESHOLD:
                        failures.append(f"{prefix} - Queue drops above threshold - "
                                        f"Expected: <= {PACKET_DROP_THRESHOLD} Actual: {dropped_packets}")
    if failures:
        raise AssertionError('\n'.join(failures))
