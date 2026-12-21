import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_220566_support_organizational_requirements_to_conduct',
    platform=['cisco_ios', 'cisco_xe'],
)
def rule_v_220566_support_organizational_requirements_to_conduct(configuration):
    """V-220566 (CISC-ND-001410, CAT II): The Cisco switch must be configured to support organizational requirements to
    conduct backups of the configuration when changes occur.

    Cisco IOS XE Switch NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_220566_support_organizational_requirements_to_conduct.ref
    Manual check: backups taken by Netpicker or another system don't show in the configuration.
    """
    pytest.skip('manual check: verify the configuration is backed up when it changes '
                '(event manager applet, Netpicker or another backup system)')
