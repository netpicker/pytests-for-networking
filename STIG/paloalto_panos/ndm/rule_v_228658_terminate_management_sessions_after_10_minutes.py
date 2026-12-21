import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_228658_terminate_management_sessions_after_10_minutes',
    platform=['paloalto_panos'],
)
def rule_v_228658_terminate_management_sessions_after_10_minutes(configuration):
    """V-228658 (PANW-NM-000069, CAT I): The Palo Alto Networks security platform must terminate management sessions
    after 10 minutes of inactivity except to fulfill documented and validated mission requirements.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228658_terminate_management_sessions_after_10_minutes.ref

    Passes with an `idle-timeout` of at most `IDLE_TIMEOUT_MAX` minutes (PAN-OS default 60).
    """
    IDLE_TIMEOUT_MAX = 10  # minutes; raise it only with a mission need documented by the AO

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
    management = config.find('devices/entry/deviceconfig/setting/management')
    timeout = int(text(management, 'idle-timeout', '60'))
    assert 0 < timeout <= IDLE_TIMEOUT_MAX, \
        f"idle-timeout is {timeout}{' (no timeout)' if not timeout else ''} minutes, at most {IDLE_TIMEOUT_MAX} allowed"
