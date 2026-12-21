import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_229029_reveal_log_messages_or_management_console_alerts',
    platform=['juniper_junos'],
)
def rule_v_229029_reveal_log_messages_or_management_console_alerts(configuration):
    """V-229029 (JUSX-DM-000165, CAT II): The Juniper SRX Services Gateway must reveal log messages or management
    console alerts only to the ISSO, ISSM, and SA roles).

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_229029_reveal_log_messages_or_management_console_alerts.ref
    Manual check: the users authorized to view the logs are an organization list.
    """
    pytest.skip('manual check: verify only the ISSO, ISSM and SA roles can view the logs and console alerts '
                '(login classes and users)')
