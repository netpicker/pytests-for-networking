import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228666_record_time_stamps_for_audit_records_that_can',
    platform=['paloalto_panos'],
)
def rule_v_228666_record_time_stamps_for_audit_records_that_can(configuration):
    """V-228666 (PANW-NM-000101, CAT II): The Palo Alto Networks security platform must record time stamps for audit
    records that can be mapped to Coordinated Universal Time (UTC) or Greenwich Mean Time (GMT).

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228666_record_time_stamps_for_audit_records_that_can.ref

    Passes when the time zone is UTC or GMT.
    """
    UTC = ('UTC', 'GMT', 'Etc/UTC', 'Etc/GMT', 'Etc/UCT', 'Etc/Universal', 'Etc/Zulu', 'Etc/GMT0', 'Etc/GMT+0',
           'Etc/GMT-0', 'Etc/Greenwich', 'GMT0', 'UCT', 'Universal', 'Zulu')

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

    zone = text(required('devices/entry/deviceconfig/system'), 'timezone')
    assert zone in UTC, f"time zone is {zone or 'not set'}: log time stamps are not in UTC"
