import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_217351_support_organizational_requirements_to_conduct',
    platform=['juniper_junos'],
)
def rule_v_217351_support_organizational_requirements_to_conduct(configuration):
    """V-217351 (JUNI-ND-001400, CAT II): The Juniper router must be configured to support organizational
    requirements to conduct backups of the configuration when changes occur.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217351_support_organizational_requirements_to_conduct.ref
    Manual check: backups taken by Netpicker or another system don't show in the configuration.
    """
    pytest.skip('manual check: verify the configuration is backed up when it changes '
                '(system archival, Netpicker or another backup system)')
