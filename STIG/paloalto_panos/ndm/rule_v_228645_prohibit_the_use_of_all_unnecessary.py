import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228645_prohibit_the_use_of_all_unnecessary',
    platform=['paloalto_panos'],
)
def rule_v_228645_prohibit_the_use_of_all_unnecessary(configuration):
    """V-228645 (PANW-NM-000046, CAT II): The Palo Alto Networks security platform must be configured to prohibit
    the use of all unnecessary and/or nonsecure functions, ports, protocols, and/or services, as defined in the PPSM
    CAL and vulnerability assessments.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228645_prohibit_the_use_of_all_unnecessary.ref

    Fails on Telnet and HTTP on the management interface, on the User-ID services and HTTP OCSP unless listed in
    `AUTHORIZED_SERVICES`, and on SNMP that is not version 3. Other services in the PPSM CAL are not checked.
    """
    AUTHORIZED_SERVICES = ()  # services the ISSO authorized, e.g. ('userid-service', 'http-ocsp')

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

    system = required('devices/entry/deviceconfig/system')
    failures = [f'management interface allows {service}' for service in ('telnet', 'http') if enabled(service)]
    failures += [f'management interface allows {service}, not in AUTHORIZED_SERVICES'
                 for service in ('userid-service', 'userid-syslog-listener-ssl', 'userid-syslog-listener-udp',
                                 'http-ocsp') if enabled(service) and service not in AUTHORIZED_SERVICES]
    version = system.find('snmp-setting/access-setting/version')
    if text(system, 'service/disable-snmp') != 'yes' and (version is None or version.find('v3') is None):
        failures.append('SNMP is not set to version 3')
    assert not failures, '; '.join(failures)
