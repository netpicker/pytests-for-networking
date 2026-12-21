import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255957_enforce_organization_defined_role_based_access',
    platform=['arista_eos'],
)
def rule_v_255957_enforce_organization_defined_role_based_access(configuration):
    """V-255957 (ARST-ND-000550, CAT II): If the Arista network device uses role-based access control, the network
    device must enforce organization-defined role-based access control policies over defined subjects and objects.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255957_enforce_organization_defined_role_based_access.ref
    Manual check: the organization's role-based access policy and the authentication server's role assignments
    don't show in the configuration. Not applicable when role-based access control is not used.
    """
    pytest.skip('manual check: verify the roles (role <name>) and the authentication server enforce the '
                'organization-defined role-based access policy (not applicable without role-based access)')
