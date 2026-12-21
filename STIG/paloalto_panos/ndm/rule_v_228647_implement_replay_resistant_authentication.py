import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228647_implement_replay_resistant_authentication',
    platform=['paloalto_panos'],
)
def rule_v_228647_implement_replay_resistant_authentication(configuration):
    """V-228647 (PANW-NM-000051, CAT II): The Palo Alto Networks security platform must implement replay-resistant
    authentication mechanisms for network access to privileged accounts.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228647_implement_replay_resistant_authentication.ref

    Fails on LDAP server profiles without SSL. Kerberos passes. RADIUS needs FIPS-CC mode, which the configuration
    doesn't show: the rule skips for a manual check when RADIUS profiles exist.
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

    profiles = {kind: config.findall(f'shared/server-profile/{kind}/entry')
                for kind in ('ldap', 'radius', 'kerberos', 'tacplus')}
    if not any(profiles.values()):
        pytest.skip('no authentication server profiles: not applicable')
    plain = [profile.get('name') for profile in profiles['ldap'] if text(profile, 'ssl') != 'yes']
    assert not plain, f"LDAP server profile {', '.join(plain)} doesn't use SSL"
    if profiles['radius'] or profiles['tacplus']:
        pytest.skip('manual check: RADIUS/TACACS+ is only replay-resistant in FIPS-CC mode (show fips-cc)')
