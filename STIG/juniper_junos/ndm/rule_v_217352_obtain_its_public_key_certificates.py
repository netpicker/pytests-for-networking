import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_217352_obtain_its_public_key_certificates',
    platform=['juniper_junos'],
)
def rule_v_217352_obtain_its_public_key_certificates(configuration):
    """V-217352 (JUNI-ND-001430, CAT II): The Juniper router must be configured to obtain its public key
    certificates from an appropriate certificate policy through an approved service provider.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217352_obtain_its_public_key_certificates.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: confirm the PKI CA profiles use a DoD-approved certificate authority')
