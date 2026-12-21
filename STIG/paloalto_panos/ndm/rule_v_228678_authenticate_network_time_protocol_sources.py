import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228678_authenticate_network_time_protocol_sources',
    platform=['paloalto_panos'],
)
def rule_v_228678_authenticate_network_time_protocol_sources(configuration):
    """V-228678 (PANW-NM-000145, CAT II): The Palo Alto Networks security platform must authenticate Network Time
    Protocol sources.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228678_authenticate_network_time_protocol_sources.ref

    Each configured NTP server (primary, secondary) needs authentication type symmetric-key or autokey. Skips when
    no NTP server is configured (V-228663 checks that).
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
    servers = {server: system.find(f'ntp-servers/{server}-ntp-server') for server in ('primary', 'secondary')}
    servers = {server: element for server, element in servers.items()
               if text(element, 'ntp-server-address')}
    if not servers:
        pytest.skip('no NTP servers configured: not applicable')
    failures = [f"{server} NTP server {text(element, 'ntp-server-address')} is not authenticated"
                for server, element in servers.items()
                if element.find('authentication-type/symmetric-key') is None
                and element.find('authentication-type/autokey') is None]
    assert not failures, '; '.join(failures)
