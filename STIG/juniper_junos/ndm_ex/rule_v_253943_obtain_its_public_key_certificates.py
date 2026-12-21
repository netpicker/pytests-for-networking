import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253943_obtain_its_public_key_certificates',
    platform=['juniper_junos'],
)
def rule_v_253943_obtain_its_public_key_certificates(configuration):
    """V-253943 (JUEX-NM-000660, CAT II): The Juniper EX switch must be configured to obtain its public key certificates
    from an appropriate certificate policy through an approved service provider.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253943_obtain_its_public_key_certificates.ref
    Manual check: the certificates are not in the configuration (show security pki local-certificate).
    """
    pytest.skip('manual check: verify the device certificates are issued by a DoD-approved certificate authority')
