import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_217332_allocate_audit_record_storage_capacity',
    platform=['juniper_junos'],
)
def rule_v_217332_allocate_audit_record_storage_capacity(configuration):
    """V-217332 (JUNI-ND-000970, CAT II): The Juniper router must be configured to allocate audit record storage
    capacity in accordance with organization-defined audit record storage requirements.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217332_allocate_audit_record_storage_capacity.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the syslog archive size and files with the audit storage requirements')
