import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_228643_produce_audit_log_records_containing_information',
    platform=['paloalto_panos'],
)
def rule_v_228643_produce_audit_log_records_containing_information(configuration):
    """V-228643 (PANW-NM-000029, CAT III): The Palo Alto Networks security platform must produce audit log records
    containing information (FQDN, unique hostname, management IP address) to establish the source of events.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228643_produce_audit_log_records_containing_information.ref

    Passes when a hostname is set and `hostname-type-in-syslog` is FQDN (the default), hostname, ipv4-address or
    ipv6-address. Whether the hostname is unique is not checked.
    """
    def panos(text):
        """The PAN-OS configuration (`show` in configure mode, XML output) as an element, or None."""
        start, end = text.find('<config'), text.rfind('</config>')
        if start < 0 or end < start:
            return None
        try:
            return ET.fromstring(text[start:end + len('</config>')])
        except ET.ParseError:
            return None

    config = panos(str(configuration or ''))
    if config is None:
        pytest.skip('no PAN-OS configuration (XML) in the backup: back up the device first')

    def text(element, path, default=None):
        """The text of the first element at `path` under `element`, or the PAN-OS default when it is not set."""
        found = element.find(path) if element is not None else None
        value = (found.text or '').strip() if found is not None else ''
        return value or default

    def required(path):
        """The element at a path of the configuration; skips the rule when the backup doesn't have it."""
        found = config.find(path)
        if found is None:
            pytest.skip(f"no '{path}' in the configuration: back up the device first")
        return found

    system = required('devices/entry/deviceconfig/system')
    failures = []
    if not text(system, 'hostname'):
        failures.append('no hostname configured')
    kind = text(config, 'devices/entry/deviceconfig/setting/management/hostname-type-in-syslog', 'FQDN')
    if kind not in ('FQDN', 'hostname', 'ipv4-address', 'ipv6-address'):
        failures.append(f'Send Hostname in Syslog is {kind}: FQDN, hostname, ipv4-address or ipv6-address required')
    assert not failures, '; '.join(failures)
