import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_220143_be_running_a_junos_release_that_is_currently',
    platform=['juniper_junos'],
)
def rule_v_220143_be_running_a_junos_release_that_is_currently(configuration):
    """V-220143 (JUNI-ND-001470, CAT I): The Juniper router must be running a Junos release that is currently
    supported by Juniper Networks.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_220143_be_running_a_junos_release_that_is_currently.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the Junos version (show version) with the Juniper end-of-support dates')
