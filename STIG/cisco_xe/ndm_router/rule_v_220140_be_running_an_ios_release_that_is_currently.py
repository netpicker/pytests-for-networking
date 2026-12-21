import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220140_be_running_an_ios_release_that_is_currently',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220140_be_running_an_ios_release_that_is_currently(configuration):
    """V-220140 (CISC-ND-001470, CAT I): The Cisco router must be running an IOS release that is currently supported by
    Cisco Systems.

    Cisco IOS XE Router NDM STIG V3R7 (01 Apr 2026).
    Check and fix text: rule_v_220140_be_running_an_ios_release_that_is_currently.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the IOS-XE release (show version) with the Cisco end-of-support dates')
