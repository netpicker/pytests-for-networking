import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234194_generate_log_records_for_a_locally_developed_list',
    platform=['fortinet'],
)
def rule_v_234194_generate_log_records_for_a_locally_developed_list(configuration):
    """V-234194 (FGFW-ND-000175, CAT II): The FortiGate device must generate log records for a locally developed list
    of auditable events.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234194_generate_log_records_for_a_locally_developed_list.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the logged events with the locally developed list')
