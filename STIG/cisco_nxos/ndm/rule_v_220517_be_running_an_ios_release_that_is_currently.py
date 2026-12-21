import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220517_be_running_an_ios_release_that_is_currently',
    platform=['cisco_nxos'],
)
def rule_v_220517_be_running_an_ios_release_that_is_currently(configuration):
    """V-220517 (CISC-ND-001470, CAT I): The Cisco switch must be running an IOS release that is currently supported
    by Cisco Systems.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220517_be_running_an_ios_release_that_is_currently.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the NX-OS version (show version) with the Cisco end-of-support dates')
