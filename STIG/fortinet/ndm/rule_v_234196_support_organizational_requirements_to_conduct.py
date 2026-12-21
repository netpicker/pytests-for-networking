import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234196_support_organizational_requirements_to_conduct',
    platform=['fortinet'],
)
def rule_v_234196_support_organizational_requirements_to_conduct(configuration):
    """V-234196 (FGFW-ND-000185, CAT II): The FortiGate device must support organizational requirements to conduct
    backups of information system documentation, including security-related documentation, when changes occur or
    weekly, whichever is sooner.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234196_support_organizational_requirements_to_conduct.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: verify a configuration backup ran within the last week')
