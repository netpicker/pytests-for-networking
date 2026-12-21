import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_228670_not_use_snmp_versions_1_or_2',
    platform=['paloalto_panos'],
)
def rule_v_228670_not_use_snmp_versions_1_or_2(configuration):
    """V-228670 (PANW-NM-000118, CAT I): The Palo Alto Networks security platform must not use SNMP Versions 1 or 2.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228670_not_use_snmp_versions_1_or_2.ref

    Fails when SNMP is not set to version 3 (unless `disable-snmp` is `yes`) and on SNMP trap server profiles that
    are not version 3.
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
    version = system.find('snmp-setting/access-setting/version')
    if text(system, 'service/disable-snmp') != 'yes' and (version is None or version.find('v3') is None):
        failures.append('SNMP is not set to version 3')
    failures += [f"SNMP trap profile {profile.get('name')} is not version 3"
                 for path in ('shared/log-settings/snmptrap/entry',
                              'devices/entry/vsys/entry/log-settings/snmptrap/entry')
                 for profile in config.findall(path) if profile.find('version/v3') is None]
    assert not failures, '; '.join(failures)
