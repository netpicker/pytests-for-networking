import json
import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)

# Ported from ANTA v1.11.0 (Apache-2.0, https://github.com/aristanetworks/anta). See ANTA/README.md.


@medium(
    name='rule_anta_verify_bfd_peers_health',
    platform=['arista_eos'],
    commands=dict(show_bfd_peers='show bfd peers | json', show_clock='show clock | json'),
)
def rule_anta_verify_bfd_peers_health(commands):
    """ANTA VerifyBFDPeersHealth: the health of BFD peers across all VRFs.

    https://anta.arista.com/stable/api/tests/bfd/#anta.tests.bfd.VerifyBFDPeersHealth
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

    DOWN_THRESHOLD = None  # hours: fail when a peer went down less than this many hours ago; None = don't check

    bfd_output = eos_output(commands, 'show_bfd_peers')
    vrfs = bfd_output.get('vrfs', {})

    def peer_sessions(peer_data):
        # ANTA reads revision 1 ({interface: stats}); the latest revision nests one level more per BFD type
        for interface, stats in peer_data.get('peerStats', {}).items():
            if 'status' in stats:
                yield interface, stats
            else:
                yield from ((interface, s) for s in stats.values() if isinstance(s, dict) and 'status' in s)

    # Check if any IPv4 or IPv6 BFD peer is configured
    if not any(vrf_data.get('ipv4Neighbors') or vrf_data.get('ipv6Neighbors') for vrf_data in vrfs.values()):
        raise AssertionError('No IPv4 or IPv6 BFD peers configured for any VRF')

    current_timestamp = eos_output(commands, 'show_clock')['utcTime'] if DOWN_THRESHOLD is not None else None
    failures = []
    for vrf, vrf_data in vrfs.items():
        all_peers = (vrf_data.get('ipv4Neighbors') or {}) | (vrf_data.get('ipv6Neighbors') or {})
        for peer_ip, peer_data in all_peers.items():
            for interface, peer_stats in peer_sessions(peer_data):
                identifier = f"Peer: {peer_ip} VRF: {vrf} Interface: {interface}" if interface \
                    else f"Peer: {peer_ip} VRF: {vrf}"
                peer_status = peer_stats.get('status')
                remote_disc = peer_stats.get('remoteDisc')
                if not (peer_status == 'up' and remote_disc != 0):
                    failures.append(f"{identifier} - Session not properly established - State: {peer_status} "
                                    f"Remote Discriminator: {remote_disc}")

                # Check if the last down is within the threshold
                if DOWN_THRESHOLD is not None:
                    hours_difference = (current_timestamp - peer_stats.get('lastDown', 0)) / 3600
                    if hours_difference < DOWN_THRESHOLD:
                        failures.append(f"{identifier} - Session failure detected within the expected uptime "
                                        f"threshold ({round(hours_difference)} hours ago)")
    if failures:
        raise AssertionError('\n'.join(failures))
