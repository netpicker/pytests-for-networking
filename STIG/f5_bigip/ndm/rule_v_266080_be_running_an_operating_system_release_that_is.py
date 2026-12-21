import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_266080_be_running_an_operating_system_release_that_is',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266080_be_running_an_operating_system_release_that_is(configuration):
    """V-266080 (F5BI-DM-300041, CAT I): The F5 BIG-IP appliance must be running an operating system release that is
    currently supported by the vendor.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266080_be_running_an_operating_system_release_that_is.ref
    Manual check: vendor support of the release is not in the configuration.
    """
    pytest.skip('manual check: verify the BIG-IP version (tmsh list cm device version) is supported by F5')
