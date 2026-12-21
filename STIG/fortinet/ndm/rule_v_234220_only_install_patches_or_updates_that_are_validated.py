import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_234220_only_install_patches_or_updates_that_are_validated',
    platform=['fortinet'],
)
def rule_v_234220_only_install_patches_or_updates_that_are_validated(configuration):
    """V-234220 (FGFW-ND-000305, CAT II): The FortiGate device must only install patches or updates that are validated
    by the vendor via digital signature or hash.

    Fortinet FortiGate Firewall NDM STIG V1R6 (30 Sep 2026).
    Check and fix text: rule_v_234220_only_install_patches_or_updates_that_are_validated.ref
    Manual check: the configuration doesn't show this.
    """
    pytest.skip('manual check: verify the update process (FortiGuard, FortiManager or a manual hash check)')
