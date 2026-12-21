import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_234199_prohibit_the_use_of_all_unnecessary_and_or_non',
    platform=['fortinet'],
)
def rule_v_234199_prohibit_the_use_of_all_unnecessary_and_or_non(configuration):
    """V-234199 (FGFW-ND-000200, CAT I): The FortiGate device must prohibit the use of all unnecessary and/or
    non-secure functions, ports, protocols, and/or services.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234199_prohibit_the_use_of_all_unnecessary_and_or_non.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: review the firewall policies and services against the PPSM CAL')
