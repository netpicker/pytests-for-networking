import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_228661_generate_an_immediate_alert_when_allocated_audit',
    platform=['paloalto_panos'],
)
def rule_v_228661_generate_an_immediate_alert_when_allocated_audit(configuration):
    """V-228661 (PANW-NM-000096, CAT III): The Palo Alto Networks security platform must generate an immediate alert
    when allocated audit record storage volume reaches 75% of repository maximum audit record storage capacity.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228661_generate_an_immediate_alert_when_allocated_audit.ref

    Passes when alarms are enabled and the log database alarm threshold of each of `DATABASES` is at most
    `THRESHOLD` percent.
    """
    THRESHOLD = 75  # percent of the log database
    DATABASES = ('traffic', 'threat', 'config', 'system', 'alarm', 'hipmatch')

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
    alarms = config.find('devices/entry/deviceconfig/setting/management/common-criteria-alarm-generation')
    assert text(alarms, 'enable-alarm-generation') == 'yes', 'alarms are not enabled'
    failures = []
    for database in DATABASES:
        threshold = text(alarms, f'log-databases-alarm-threshold/{database}')
        if threshold is None or int(threshold) > THRESHOLD:
            failures.append(f"{database} {threshold or 'not set (90)'}")
    assert not failures, f"log database alarm thresholds above {THRESHOLD}%: {', '.join(failures)}"
