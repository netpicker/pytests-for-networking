import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253939_generate_log_records_for_a_locally_developed_list',
    platform=['juniper_junos'],
)
def rule_v_253939_generate_log_records_for_a_locally_developed_list(configuration):
    """V-253939 (JUEX-NM-000620, CAT II): The Juniper EX switch must be configured to generate log records for a locally
    developed list of auditable events.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253939_generate_log_records_for_a_locally_developed_list.ref
    Manual check: the locally developed list of auditable events is organization-defined.
    """
    pytest.skip('manual check: verify the syslog facilities, levels and match conditions cover the locally '
                'developed list of auditable events')
