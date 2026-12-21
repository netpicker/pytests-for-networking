import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_266074_manage_local_audit_storage_capacity_in_accordance',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266074_manage_local_audit_storage_capacity_in_accordance(configuration):
    """V-266074 (F5BI-DM-300033, CAT III): The F5 BIG-IP appliance must manage local audit storage capacity in
    accordance with organization-defined audit record storage requirements.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266074_manage_local_audit_storage_capacity_in_accordance.ref
    Manual check: the log storage settings must match the System Security Plan.
    """
    pytest.skip('manual check: verify log rotation, log age, archive copies and the alertd message count '
                'follow the System Security Plan')
