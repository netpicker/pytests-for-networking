import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234198_use_dow_approved_certificate_authorities_cas',
    platform=['fortinet'],
)
def rule_v_234198_use_dow_approved_certificate_authorities_cas(configuration):
    """V-234198 (FGFW-ND-000195, CAT II): The FortiGate device must use DoW-approved Certificate Authorities (CAs) for
    public key certificates.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234198_use_dow_approved_certificate_authorities_cas.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: verify the certificates come from DoW-approved CAs')
