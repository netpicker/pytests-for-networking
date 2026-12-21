import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266971_conduct_backups_of_system_level_information',
    platform=['aruba_os'],
)
def rule_v_266971_conduct_backups_of_system_level_information(configuration):
    """V-266971 (ARBA-ND-000340, CAT II): AOS must be configured to conduct backups of system-level information
    contained in the information system when changes occur.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266971_conduct_backups_of_system_level_information.ref
    Manual check: backups taken by Netpicker or another system don't show in the configuration.
    """
    pytest.skip('manual check: verify the configuration is backed up when it changes (Netpicker, backup config and '
                'copy to a central server, or another backup system)')
