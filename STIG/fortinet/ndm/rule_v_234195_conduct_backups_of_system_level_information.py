import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234195_conduct_backups_of_system_level_information',
    platform=['fortinet'],
)
def rule_v_234195_conduct_backups_of_system_level_information(configuration):
    """V-234195 (FGFW-ND-000180, CAT II): The FortiGate device must conduct backups of system-level information
    contained in the information system when changes occur.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234195_conduct_backups_of_system_level_information.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: review the configuration revisions on the device')
