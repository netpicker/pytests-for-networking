import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234182_generate_an_immediate_real_time_alert_of_all_audit',
    platform=['fortinet'],
)
def rule_v_234182_generate_an_immediate_real_time_alert_of_all_audit(configuration):
    """V-234182 (FGFW-ND-000115, CAT II): The FortiGate device must generate an immediate real-time alert of all audit
    failure events requiring real-time alerts.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234182_generate_an_immediate_real_time_alert_of_all_audit.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: review the automation stitches that alert on audit failures')
