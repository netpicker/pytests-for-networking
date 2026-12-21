import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_216545_back_up_the_configuration_when_changes_occur',
    platform=['cisco_xr'],
)
def rule_v_216545_back_up_the_configuration_when_changes_occur(configuration):
    """V-216545 (CISC-ND-001410, CAT II): The Cisco router must be configured to back up the configuration when changes
    occur.

    Cisco IOS XR Router NDM STIG V3R6 (01 Apr 2026).
    Check and fix text: rule_v_216545_back_up_the_configuration_when_changes_occur.ref
    Manual check: backups taken by Netpicker or another system don't show in the configuration.
    """
    pytest.skip('manual check: verify the configuration is backed up when it changes '
                '(configuration commit auto-save, Netpicker or another backup system)')
