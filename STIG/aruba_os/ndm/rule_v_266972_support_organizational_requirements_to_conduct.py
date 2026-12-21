import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_266972_support_organizational_requirements_to_conduct',
    platform=['aruba_os'],
)
def rule_v_266972_support_organizational_requirements_to_conduct(configuration):
    """V-266972 (ARBA-ND-000341, CAT II): AOS must support organizational requirements to conduct backups of information
    system documentation, including security-related documentation, when changes occur or weekly, whichever is sooner.

    HPE Aruba Networking AOS NDM STIG V1R2 (30 Sep 2026).
    Check and fix text: rule_v_266972_support_organizational_requirements_to_conduct.ref
    Manual check: a site backup policy; backups don't show in the configuration.
    """
    pytest.skip('manual check: verify the site backs up the configuration and system documentation when changes occur'
                ' or weekly, whichever is sooner')
