import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_223235_implement_service_redundancy_to_protect_against',
    platform=['juniper_junos'],
)
def rule_v_223235_implement_service_redundancy_to_protect_against(configuration):
    """V-223235 (JUSX-DM-000164, CAT III): The Juniper SRX Services Gateway must implement service redundancy to protect
    against or limit the effects of common types of Denial of Service (DoS) attacks on the device itself.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223235_implement_service_redundancy_to_protect_against.ref
    Manual check: service redundancy is required only by organization policy, and its state is operational (show chassis
    cluster interfaces).
    """
    pytest.skip('manual check: if the organization requires service redundancy, verify the chassis cluster '
                'redundancy groups monitor the interfaces (show chassis cluster interfaces)')
