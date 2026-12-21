import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216546_obtain_its_public_key_certificates',
    platform=['cisco_xr'],
)
def rule_v_216546_obtain_its_public_key_certificates(configuration):
    """V-216546 (CISC-ND-001440, CAT II): The Cisco router must be configured to obtain its public key certificates from
    an appropriate certificate policy through an approved service provider.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216546_obtain_its_public_key_certificates.ref
    Manual check: the CA a certificate comes from can't be judged from the configuration.
    """
    pytest.skip("manual check: verify the router's certificates come from a DoD or DoD-approved CA "
                '(crypto ca trustpoint enrollment url); not applicable without public key certificates')
