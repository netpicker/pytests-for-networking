import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228660_automatically_lock_the_account_until_the_locked',
    platform=['paloalto_panos'],
)
def rule_v_228660_automatically_lock_the_account_until_the_locked(configuration):
    """V-228660 (PANW-NM-000092, CAT II): The Palo Alto Networks security platform must automatically lock the
    account until the locked account is released by an administrator when three unsuccessful logon attempts in 15
    minutes are exceeded.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228660_automatically_lock_the_account_until_the_locked.ref

    Every administrator other than the account of last resort needs an authentication profile with a lockout of 3 or
    fewer failed attempts and a lockout time of 0 (locked until an administrator unlocks it). Without
    `ACCOUNT_OF_LAST_RESORT`, the account of last resort is the local account when there is only one (V-268323
    checks that).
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

    accounts = [user for user in users() if user.get('name') not in last_resort()]
    if not accounts:
        pytest.skip('no administrator accounts other than the account of last resort: not applicable')
    failures = []
    for user in accounts:
        name = text(user, 'authentication-profile')
        profile = authentication_profile(name)
        if profile is None:
            failures.append(f"{user.get('name')} has no authentication profile" if name is None
                            else f"{user.get('name')}: authentication profile {name} is not defined")
            continue
        attempts = text(profile, 'lockout/failed-attempts', '0')
        lockout_time = text(profile, 'lockout/lockout-time')
        if not 0 < int(attempts) <= 3:
            failures.append(f'authentication profile {name}: failed-attempts {attempts}, 1 to 3 required')
        if lockout_time != '0':
            failures.append(f"authentication profile {name}: lockout-time {lockout_time or 'not set'}, 0 required "
                            f"(locked until released)")
    assert not failures, '; '.join(sorted(set(failures)))
