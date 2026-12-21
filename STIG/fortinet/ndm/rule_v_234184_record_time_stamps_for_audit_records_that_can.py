import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234184_record_time_stamps_for_audit_records_that_can',
    platform=['fortinet'],
)
def rule_v_234184_record_time_stamps_for_audit_records_that_can(configuration):
    """V-234184 (FGFW-ND-000125, CAT II): The FortiGate device must record time stamps for audit records that can be
    mapped to Coordinated Universal Time (UTC) or Greenwich Mean Time (GMT).

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234184_record_time_stamps_for_audit_records_that_can.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: verify in the event log details that time stamps map to UTC/GMT')
