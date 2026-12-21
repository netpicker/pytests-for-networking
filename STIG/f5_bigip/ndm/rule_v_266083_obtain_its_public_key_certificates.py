import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266083_obtain_its_public_key_certificates',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266083_obtain_its_public_key_certificates(configuration):
    """V-266083 (F5BI-DM-300044, CAT II): The F5 BIG-IP appliance must obtain its public key certificates from an
    appropriate certificate policy through an approved service provider.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266083_obtain_its_public_key_certificates.ref
    Manual check: the issuer of the device certificate is not in the configuration.
    """
    pytest.skip('manual check: verify the device certificate (/config/httpd/conf/ssl.crt/server.crt) is '
                'issued by a DoD-approved CA')
