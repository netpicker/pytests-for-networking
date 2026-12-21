import xml.etree.ElementTree as ET

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_268323_only_one_local_account_to_be_used_as_the_account',
    platform=['paloalto_panos'],
)
def rule_v_268323_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-268323 (PANW-NM-000048, CAT II): The Palo Alto device must be configured with only one local account to be
    used as the account of last resort in the event the authentication server is unavailable.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_268323_only_one_local_account_to_be_used_as_the_account.ref

    Local accounts are administrators without an authentication profile or with a local-database one. Passes with
    exactly one local account.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the one local account allowed, e.g. 'emergency'; None: any one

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
    local = [user.get('name') for user in accounts if is_local(user)]
    assert len(local) == 1, f"{len(local)} local accounts ({', '.join(local) or 'none'}), exactly one allowed"
    assert not ACCOUNT_OF_LAST_RESORT or local == [ACCOUNT_OF_LAST_RESORT], \
        f'local account {local[0]} is not the account of last resort {ACCOUNT_OF_LAST_RESORT}'
