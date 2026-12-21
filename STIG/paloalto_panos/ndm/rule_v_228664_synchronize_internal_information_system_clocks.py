import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_228664_synchronize_internal_information_system_clocks',
    platform=['paloalto_panos'],
)
def rule_v_228664_synchronize_internal_information_system_clocks(configuration):
    """V-228664 (PANW-NM-000099, CAT III): The Palo Alto Networks security platform must synchronize internal
    information system clocks to the authoritative time source when the time difference is greater than one second.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228664_synchronize_internal_information_system_clocks.ref

    Passes when a primary and a secondary NTP server are configured.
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

    required('devices/entry/deviceconfig/system')
    missing = [server for server in ('primary', 'secondary')
               if not text(config, f'devices/entry/deviceconfig/system/ntp-servers/{server}-ntp-server/'
                                   f'ntp-server-address')]
    assert not missing, f"no {' and '.join(missing)} NTP server configured"
