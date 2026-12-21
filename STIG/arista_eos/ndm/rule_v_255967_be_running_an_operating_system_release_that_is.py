import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_255967_be_running_an_operating_system_release_that_is',
    platform=['arista_eos'],
)
def rule_v_255967_be_running_an_operating_system_release_that_is(configuration):
    """V-255967 (ARST-ND-000860, CAT I): The Arista network device must be running an operating system release that
    is currently supported by the vendor.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255967_be_running_an_operating_system_release_that_is.ref
    Manual check: whether the EOS release is supported by Arista does not show in the configuration.
    """
    pytest.skip('manual check: verify the EOS release (show version) is supported by Arista '
                '(arista.com Support, Software Download, active releases)')
