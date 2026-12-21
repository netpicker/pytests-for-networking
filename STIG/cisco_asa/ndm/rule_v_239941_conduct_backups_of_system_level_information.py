import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239941_conduct_backups_of_system_level_information',
    platform=['cisco_asa'],
)
def rule_v_239941_conduct_backups_of_system_level_information(configuration):
    """V-239941 (CASA-ND-001350, CAT II): The Cisco ASA must be configured to conduct backups of system-level
    information contained in the information system when changes occur.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239941_conduct_backups_of_system_level_information.ref
    Manual check: backups taken by Netpicker or another system don't show in the configuration.
    """
    pytest.skip('manual check: verify the configuration is backed up when it changes '
                '(event manager applet, Netpicker or another backup system)')
