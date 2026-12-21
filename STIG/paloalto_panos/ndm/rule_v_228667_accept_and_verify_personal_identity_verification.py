import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228667_accept_and_verify_personal_identity_verification',
    platform=['paloalto_panos'],
)
def rule_v_228667_accept_and_verify_personal_identity_verification(configuration):
    """V-228667 (PANW-NM-000110, CAT II): The Palo Alto Networks security platform must accept and verify Personal
    Identity Verification (PIV) credentials.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228667_accept_and_verify_personal_identity_verification.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: confirm the DoD CA certificates, the certificate profile and OCSP for PIV logon')
