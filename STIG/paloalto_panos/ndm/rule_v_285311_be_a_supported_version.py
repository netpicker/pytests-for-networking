import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_285311_be_a_supported_version',
    platform=['paloalto_panos'],
)
def rule_v_285311_be_a_supported_version(configuration):
    """V-285311 (PANW-NM-999999, CAT I): The version of the Palo Alto Networks security platform must be a supported
    version.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_285311_be_a_supported_version.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: compare the PAN-OS version (show system info) with the Palo Alto end-of-life dates')
