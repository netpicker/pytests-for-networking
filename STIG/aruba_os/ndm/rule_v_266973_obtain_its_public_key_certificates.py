import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266973_obtain_its_public_key_certificates',
    platform=['aruba_os'],
)
def rule_v_266973_obtain_its_public_key_certificates(configuration):
    """V-266973 (ARBA-ND-000344, CAT II): AOS must obtain its public key certificates from an appropriate certificate
    policy through an approved service provider.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266973_obtain_its_public_key_certificates.ref
    Manual check: the configuration doesn't show who issued the certificates.
    """
    pytest.skip('manual check: verify the server certificate (show crypto-local pki ServerCert) is issued by DoW PKI '
                'or another approved service provider; N/A without PKI')
