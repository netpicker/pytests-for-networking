import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_217349_generate_log_records_for_a_locally_developed_list',
    platform=['juniper_junos'],
)
def rule_v_217349_generate_log_records_for_a_locally_developed_list(configuration):
    """V-217349 (JUNI-ND-001340, CAT II): The Juniper router must be configured to generate log records for a
    locally developed list of auditable events.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217349_generate_log_records_for_a_locally_developed_list.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the syslog files and hosts with the locally developed list of auditable events')
