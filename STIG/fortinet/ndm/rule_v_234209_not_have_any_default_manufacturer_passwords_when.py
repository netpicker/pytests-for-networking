import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234209_not_have_any_default_manufacturer_passwords_when',
    platform=['fortinet'],
)
def rule_v_234209_not_have_any_default_manufacturer_passwords_when(configuration):
    """V-234209 (FGFW-ND-000250, CAT II): The FortiGate device must not have any default manufacturer passwords when
    deployed.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234209_not_have_any_default_manufacturer_passwords_when.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: try to log in as admin with the default (blank) password')
