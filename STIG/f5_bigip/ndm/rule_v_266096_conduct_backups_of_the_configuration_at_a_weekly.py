import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266096_conduct_backups_of_the_configuration_at_a_weekly',
    platform=['f5_linux', 'f5_ltm', 'f5_tmsh'],
)
def rule_v_266096_conduct_backups_of_the_configuration_at_a_weekly(configuration):
    """V-266096 (F5BI-DM-300060, CAT II): The F5 BIG-IP appliance must conduct backups of the configuration at a weekly
    or organization-defined frequency and store on a separate device.

    F5 BIG-IP TMOS NDM STIG V1R3 (30 Sep 2026).
    Check and fix text: rule_v_266096_conduct_backups_of_the_configuration_at_a_weekly.ref
    Manual check: backups taken by Netpicker or another system (UCS archives) don't show in the configuration.
    """
    pytest.skip('manual check: verify the configuration is backed up weekly or at the organization-defined '
                'frequency to a separate device (UCS archives, Netpicker or another backup system)')
