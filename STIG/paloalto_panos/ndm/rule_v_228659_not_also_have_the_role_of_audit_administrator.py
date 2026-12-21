import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_228659_not_also_have_the_role_of_audit_administrator',
    platform=['paloalto_panos'],
)
def rule_v_228659_not_also_have_the_role_of_audit_administrator(configuration):
    """V-228659 (PANW-NM-000075, CAT II): Administrators in the role of Security Administrator,  Cryptographic
    Administrator, or Audit Administrator must not also have the role of Audit Administrator.

    Palo Alto Networks NDM STIG V3R4 (01 Jul 2026).
    Check and fix text: rule_v_228659_not_also_have_the_role_of_audit_administrator.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: confirm no person holds two of the Security, Crypto and Audit Administrator roles')
