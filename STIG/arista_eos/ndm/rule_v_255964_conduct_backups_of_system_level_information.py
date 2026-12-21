import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255964_conduct_backups_of_system_level_information',
    platform=['arista_eos'],
)
def rule_v_255964_conduct_backups_of_system_level_information(configuration):
    """V-255964 (ARST-ND-000820, CAT II): The network device must be configured to conduct backups of system level
    information contained in the information system when changes occur.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255964_conduct_backups_of_system_level_information.ref
    Manual check: backups taken by Netpicker or another system don't show in the configuration.
    """
    pytest.skip('manual check: verify the configuration is backed up when it changes '
                '(event-handler with trigger on-startup-config, Netpicker or another backup system)')
