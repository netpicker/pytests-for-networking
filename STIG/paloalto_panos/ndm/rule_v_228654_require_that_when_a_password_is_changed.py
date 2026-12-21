import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228654_require_that_when_a_password_is_changed',
    platform=['paloalto_panos'],
)
def rule_v_228654_require_that_when_a_password_is_changed(configuration):
    """V-228654 (PANW-NM-000059, CAT II): If multifactor authentication is not available and passwords must be used,
    the Palo Alto Networks security platform must require that when a password is changed, the characters are
    changed in at least 8 of the positions within the password.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228654_require_that_when_a_password_is_changed.ref

    Passes when password complexity is enabled with `new-password-differs-by-characters` 8 or more.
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

    complexity = required('mgt-config/password-complexity')
    assert text(complexity, 'enabled') == 'yes', 'minimum password complexity is not enabled'
    count = int(text(complexity, 'new-password-differs-by-characters', '0'))
    assert count >= 8, \
        f'password complexity new-password-differs-by-characters is {count}: at least 8 characters must change'
