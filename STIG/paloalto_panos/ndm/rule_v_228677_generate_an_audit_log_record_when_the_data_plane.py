import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228677_generate_an_audit_log_record_when_the_data_plane',
    platform=['paloalto_panos'],
)
def rule_v_228677_generate_an_audit_log_record_when_the_data_plane(configuration):
    """V-228677 (PANW-NM-000144, CAT II): The Palo Alto Networks security platform must generate an audit log record
    when the Data Plane CPU utilization is 100%.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228677_generate_an_audit_log_record_when_the_data_plane.ref

    Passes with `enable-log-high-dp-load yes`.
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

    required('devices/entry/deviceconfig')
    assert text(config, 'devices/entry/deviceconfig/setting/management/enable-log-high-dp-load') == 'yes', \
        'Enable Log on High DP Load is off'
