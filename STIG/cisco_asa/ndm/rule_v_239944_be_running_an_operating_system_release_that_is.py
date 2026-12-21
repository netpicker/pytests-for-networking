import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_239944_be_running_an_operating_system_release_that_is',
    platform=['cisco_asa'],
)
def rule_v_239944_be_running_an_operating_system_release_that_is(configuration):
    """V-239944 (CASA-ND-001420, CAT I): The Cisco ASA must be running an operating system release that is currently
    supported by Cisco Systems.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239944_be_running_an_operating_system_release_that_is.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the ASA version (show version) with the Cisco '
                'end-of-support dates')
