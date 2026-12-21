import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228671_off_load_audit_records_onto_a_different_system',
    platform=['paloalto_panos'],
)
def rule_v_228671_off_load_audit_records_onto_a_different_system(configuration):
    """V-228671 (PANW-NM-000128, CAT II): The Palo Alto Networks security platform must off-load audit records onto
    a different system or media than the system being audited.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228671_off_load_audit_records_onto_a_different_system.ref

    Passes when a syslog server profile has a server, and system, config, traffic and threat logs are sent to
    syslog: system and threat logs of every severity, traffic and config logs with any filter. Whether the log
    forwarding profiles are used by the security rules is not checked.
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

    def all_severities(filters):
        """Whether log filters together cover every severity ('All Logs', or each severity named)."""
        joined = ' '.join(filters)
        return 'All Logs' in joined or all(severity in joined
                                           for severity in ('critical', 'high', 'medium', 'low', 'informational'))

    def match_lists(log_type, destination):
        """The filters of the log settings of `log_type` that send to `destination` (send-syslog, ...).

        system and config logs: Device >> Log Settings; traffic and threat logs: the log forwarding profiles,
        shared and per vsys.
        """
        if log_type in ('system', 'config'):
            entries = config.findall(f'shared/log-settings/{log_type}/match-list/entry')
        else:
            entries = [entry for path in ('shared/log-settings/profiles/entry/match-list/entry',
                                          'devices/entry/vsys/entry/log-settings/profiles/entry/match-list/entry')
                       for entry in config.findall(path) if text(entry, 'log-type') == log_type]
        return [text(entry, 'filter', 'All Logs') for entry in entries
                if entry.find(f'{destination}/member') is not None]

    profiles = [profile for path in ('shared/log-settings/syslog/entry',
                                     'devices/entry/vsys/entry/log-settings/syslog/entry')
                for profile in config.findall(path) if profile.find('server/entry/server') is not None]
    assert profiles, 'no syslog server profile with a server'
    failures = []
    for log_type in ('system', 'config', 'traffic', 'threat'):
        filters = match_lists(log_type, 'send-syslog')
        if not filters:
            failures.append(f'{log_type} logs are not sent to syslog')
        elif log_type in ('system', 'threat') and not all_severities(filters):
            failures.append(f"{log_type} logs sent to syslog cover only: {', '.join(filters)}")
    assert not failures, '; '.join(failures)
