import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_216549_be_running_an_ios_release_that_is_currently',
    platform=['cisco_xr'],
)
def rule_v_216549_be_running_an_ios_release_that_is_currently(configuration):
    """V-216549 (CISC-ND-001470, CAT I): The Cisco router must be running an IOS release that is currently supported by
    Cisco Systems.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216549_be_running_an_ios_release_that_is_currently.ref
    Manual check: Cisco's support life cycle is not in the configuration.
    """
    pytest.skip('manual check: verify the IOS XR release (show version) is still supported by Cisco')
