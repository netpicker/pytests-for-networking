import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234180_allocate_audit_record_storage_capacity',
    platform=['fortinet'],
)
def rule_v_234180_allocate_audit_record_storage_capacity(configuration):
    """V-234180 (FGFW-ND-000105, CAT II): The FortiGate device must allocate audit record storage capacity in
    accordance with organization-defined audit record storage requirements.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234180_allocate_audit_record_storage_capacity.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: the log storage size is organization-defined')
