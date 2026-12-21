import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228669_only_allow_the_use_of_secure_protocols',
    platform=['paloalto_panos'],
)
def rule_v_228669_only_allow_the_use_of_secure_protocols(configuration):
    """V-228669 (PANW-NM-000117, CAT II): The Palo Alto Networks security platform must only allow the use of secure
    protocols that implement cryptographic mechanisms to protect the integrity of maintenance and diagnostic
    communications for nonlocal maintenance sessions.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228669_only_allow_the_use_of_secure_protocols.ref

    Fails when the management interface allows Telnet or HTTP (`disable-telnet` / `disable-http` set to `no`), and
    when an interface management profile allows them.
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

    def enabled(service):
        """Whether a management interface service is on: `disable-<service>` is `no`. A missing setting counts as
        disabled, as in Palo Alto's STIG validation skillet (telnet and HTTP ship disabled)."""
        return text(config, f'devices/entry/deviceconfig/system/service/disable-{service}') == 'no'

    failures = [f'management interface allows {service}' for service in ('telnet', 'http') if enabled(service)]
    for profile in config.findall('devices/entry/network/profiles/interface-management-profile/entry'):
        failures += [f"interface management profile {profile.get('name')} allows {service}"
                     for service in ('telnet', 'http') if text(profile, service) == 'yes']
    assert not failures, '; '.join(failures)
