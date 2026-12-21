import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220515_obtain_its_public_key_certificates',
    platform=['cisco_nxos'],
)
def rule_v_220515_obtain_its_public_key_certificates(configuration):
    """V-220515 (CISC-ND-001440, CAT II): The Cisco switch must be configured to obtain its public key certificates
    from an appropriate certificate policy through an approved service provider.

    Cisco NX OS Switch NDM STIG V3R6 (05 Jan 2026).
    Check and fix text: rule_v_220515_obtain_its_public_key_certificates.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: verify CA certificates (show crypto ca certificates) are DoD-approved; N/A without PKI')
