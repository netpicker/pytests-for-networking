import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_234193_be_running_an_operating_system_release_that_is',
    platform=['fortinet'],
)
def rule_v_234193_be_running_an_operating_system_release_that_is(configuration):
    """V-234193 (FGFW-ND-000170, CAT I): The FortiGate device must be running an operating system release that is
    currently supported by the vendor.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234193_be_running_an_operating_system_release_that_is.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the FortiOS version with the Fortinet product life cycle')
