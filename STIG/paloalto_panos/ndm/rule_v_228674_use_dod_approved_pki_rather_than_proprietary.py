import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228674_use_dod_approved_pki_rather_than_proprietary',
    platform=['paloalto_panos'],
)
def rule_v_228674_use_dod_approved_pki_rather_than_proprietary(configuration):
    """V-228674 (PANW-NM-000141, CAT II): The Palo Alto Networks security platform must use DoD-approved PKI rather
    than proprietary or self-signed device certificates.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228674_use_dod_approved_pki_rather_than_proprietary.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: confirm that the device certificates are issued by DoD-approved PKI')
