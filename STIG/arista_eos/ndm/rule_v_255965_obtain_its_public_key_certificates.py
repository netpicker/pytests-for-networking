import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255965_obtain_its_public_key_certificates',
    platform=['arista_eos'],
)
def rule_v_255965_obtain_its_public_key_certificates(configuration):
    """V-255965 (ARST-ND-000840, CAT II): The Arista network device must obtain its public key certificates from an
    appropriate certificate policy through an approved service provider.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255965_obtain_its_public_key_certificates.ref
    Manual check: whether the certificates come from a DoD-approved CA shows in `dir certificate:`, not in the
    configuration. Not applicable when no PKI certificates are used.
    """
    pytest.skip('manual check: verify the device certificates were issued by a DoD-approved certificate authority '
                '(not applicable without PKI certificates)')
