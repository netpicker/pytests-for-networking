import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266065_terminate_shared_group_account_credentials_when',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266065_terminate_shared_group_account_credentials_when(configuration):
    """V-266065 (F5BI-DM-300003, CAT II): The F5 BIG-IP appliance must terminate shared/group account credentials when
    members leave the group.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266065_terminate_shared_group_account_credentials_when.ref
    Manual check: which shared or group accounts must not be active is organization knowledge.
    """
    pytest.skip('manual check: verify no shared or group account (tmsh list auth user) stays active '
                'after its members leave the group')
