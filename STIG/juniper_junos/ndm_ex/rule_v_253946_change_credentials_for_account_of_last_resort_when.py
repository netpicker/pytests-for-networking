import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253946_change_credentials_for_account_of_last_resort_when',
    platform=['juniper_junos'],
)
def rule_v_253946_change_credentials_for_account_of_last_resort_when(configuration):
    """V-253946 (JUEX-NM-000910, CAT II): The Juniper EX switch must change credentials for account of last resort when
    administrators who know the credential leave the organization.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253946_change_credentials_for_account_of_last_resort_when.ref
    Manual check: the procedure is documented in the SSP.
    """
    pytest.skip('manual check: verify the SSP requires changing the account of last resort and root passwords '
                'when an administrator who knows them leaves')
