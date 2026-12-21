import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_228676_not_use_the_default_admin_account_password',
    platform=['paloalto_panos'],
)
def rule_v_228676_not_use_the_default_admin_account_password(configuration):
    """V-228676 (PANW-NM-000143, CAT I): The Palo Alto Networks security platform must not use the default admin
    account password.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228676_not_use_the_default_admin_account_password.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: log on with admin/admin and confirm the logon is refused')
