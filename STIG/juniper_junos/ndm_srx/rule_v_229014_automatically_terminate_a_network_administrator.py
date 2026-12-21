import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_229014_automatically_terminate_a_network_administrator',
    platform=['juniper_junos'],
)
def rule_v_229014_automatically_terminate_a_network_administrator(configuration):
    """V-229014 (JUSX-DM-000007, CAT II): The Juniper SRX Services Gateway must automatically terminate a network
    administrator session after organization-defined conditions or trigger events requiring session disconnect.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_229014_automatically_terminate_a_network_administrator.ref
    Manual check: the triggers for automated logout are organization-defined.
    """
    pytest.skip('manual check: if the organization defines triggers for automated logout, verify they are '
                'configured (login class allowed-days, access-start, access-end)')
