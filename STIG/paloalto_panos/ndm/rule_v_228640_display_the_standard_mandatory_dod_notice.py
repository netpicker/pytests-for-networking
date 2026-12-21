import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_228640_display_the_standard_mandatory_dod_notice',
    platform=['paloalto_panos'],
)
def rule_v_228640_display_the_standard_mandatory_dod_notice(configuration):
    """V-228640 (PANW-NM-000016, CAT III): The Palo Alto Networks security platform must display the Standard
    Mandatory DoD Notice and Consent Banner before granting access to the device.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228640_display_the_standard_mandatory_dod_notice.ref

    Passes when the login banner starts with the DoD Notice and Consent Banner (or is the short banner). Only the
    start of the banner is compared.
    """
    BANNER = 'You are accessing a U.S. Government (USG) Information System (IS)'  # start of the DoD banner
    SHORT_BANNER = "I've read & consent to terms in IS user agreem't."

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

    banner = ' '.join((text(required('devices/entry/deviceconfig/system'), 'login-banner') or '').split())
    assert banner, 'no login banner: the DoD Notice and Consent Banner is not shown before login'
    assert banner.startswith(BANNER) or banner == SHORT_BANNER, \
        f'the login banner is not the DoD Notice and Consent Banner: {banner[:80]}'
