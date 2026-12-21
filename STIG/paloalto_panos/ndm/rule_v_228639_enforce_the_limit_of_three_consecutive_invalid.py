import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228639_enforce_the_limit_of_three_consecutive_invalid',
    platform=['paloalto_panos'],
)
def rule_v_228639_enforce_the_limit_of_three_consecutive_invalid(configuration):
    """V-228639 (PANW-NM-000015, CAT II): The Palo Alto Networks security platform must enforce the limit of three
    consecutive invalid logon attempts.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228639_enforce_the_limit_of_three_consecutive_invalid.ref

    Every administrator must be locked out after at most 3 failed attempts: the lockout of the account's
    authentication profile, or the device's `admin-lockout` for an account without one.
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

    accounts = users()
    if not accounts:
        pytest.skip('no administrator accounts in the configuration: not applicable')
    failures = []
    for user in accounts:
        name = text(user, 'authentication-profile')
        if name is None:
            source = 'admin-lockout'
            attempts = text(config, 'devices/entry/deviceconfig/setting/management/admin-lockout/failed-attempts')
        else:
            source = f'authentication profile {name}'
            attempts = text(authentication_profile(name), 'lockout/failed-attempts')
        if not attempts or not 0 < int(attempts) <= 3:
            failures.append(f"{user.get('name')}: {source} failed-attempts is {attempts or 'not set'}, "
                            f"1 to 3 required")
    assert not failures, '; '.join(failures)
