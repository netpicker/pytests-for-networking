import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_253945_an_operating_system_release_that_is_currently',
    platform=['juniper_junos'],
)
def rule_v_253945_an_operating_system_release_that_is_currently(configuration):
    """V-253945 (JUEX-NM-000680, CAT I): The Juniper EX switch must be configured with an operating system release that
    is currently supported by the vendor.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253945_an_operating_system_release_that_is_currently.ref
    Manual check: vendor support of the Junos release is not in the configuration.
    """
    pytest.skip('manual check: verify the Junos release is supported by Juniper (show version)')
