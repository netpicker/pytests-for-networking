import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_223207_use_dod_approved_pki_rather_than_proprietary',
    platform=['juniper_junos'],
)
def rule_v_223207_use_dod_approved_pki_rather_than_proprietary(configuration):
    """V-223207 (JUSX-DM-000105, CAT II): The Juniper SRX Services Gateway must use DOD-approved PKI rather than
    proprietary or self-signed device certificates.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223207_use_dod_approved_pki_rather_than_proprietary.ref
    Manual check: the certificates are not in the configuration (show security pki local-certificate).
    """
    pytest.skip('manual check: verify the device certificates are issued by a DoD-approved certificate authority')
