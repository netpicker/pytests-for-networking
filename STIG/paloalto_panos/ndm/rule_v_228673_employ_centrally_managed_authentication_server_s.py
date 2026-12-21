import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228673_employ_centrally_managed_authentication_server_s',
    platform=['paloalto_panos'],
)
def rule_v_228673_employ_centrally_managed_authentication_server_s(configuration):
    """V-228673 (PANW-NM-000136, CAT II): The Palo Alto Networks security platform must employ centrally managed
    authentication server(s).

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228673_employ_centrally_managed_authentication_server_s.ref

    Passes when an authentication server profile (RADIUS, LDAP, Kerberos, TACACS+) exists and every administrator
    other than the account of last resort uses an authentication profile with a server method (or SAML). Without
    `ACCOUNT_OF_LAST_RESORT`, the account of last resort is the local account when there is only one.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the emergency account, e.g. 'emergency'; None: the one local account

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

    def users():
        """The administrator accounts (mgt-config users)."""
        return config.findall('mgt-config/users/entry')

    def authentication_profile(name):
        """An authentication profile by name, shared or in a vsys; None when it is not defined."""
        for path in ('shared/authentication-profile/entry', 'devices/entry/vsys/entry/authentication-profile/entry'):
            for profile in config.findall(path):
                if profile.get('name') == name:
                    return profile
        return None

    def method(profile):
        """The authentication method of a profile: local-database, radius, ldap, kerberos, tacplus, saml-idp."""
        found = profile.find('method') if profile is not None else None
        return found[0].tag if found is not None and len(found) else None

    def is_local(user):
        """Whether the account authenticates on the device itself: no authentication profile, or a local one."""
        name = text(user, 'authentication-profile')
        return name is None or method(authentication_profile(name)) in (None, 'local-database')

    def last_resort():
        """The account of last resort: ACCOUNT_OF_LAST_RESORT, or else the local account when there is one only."""
        if ACCOUNT_OF_LAST_RESORT:
            return {ACCOUNT_OF_LAST_RESORT}
        local = {user.get('name') for user in users() if is_local(user)}
        return local if len(local) == 1 else set()

    servers = [profile for kind in ('radius', 'ldap', 'kerberos', 'tacplus')
               for profile in config.findall(f'shared/server-profile/{kind}/entry')]
    assert servers, 'no authentication server profile (RADIUS, LDAP, Kerberos or TACACS+)'
    local = [user.get('name') for user in users() if user.get('name') not in last_resort()
             and method(authentication_profile(text(user, 'authentication-profile')))
             not in ('radius', 'ldap', 'kerberos', 'tacplus', 'saml-idp')]
    assert not local, f"{', '.join(local)} not authenticated by an authentication server"
