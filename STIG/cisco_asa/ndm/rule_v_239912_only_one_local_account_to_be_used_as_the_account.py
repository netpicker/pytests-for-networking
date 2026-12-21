import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_239912_only_one_local_account_to_be_used_as_the_account',
    platform=['cisco_asa'],
)
def rule_v_239912_only_one_local_account_to_be_used_as_the_account(configuration):
    """V-239912 (CASA-ND-000450, CAT II): The Cisco ASA must be configured with only one local account to be used as the
    account of last resort in the event the authentication server is unavailable.

    Cisco ASA NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_239912_only_one_local_account_to_be_used_as_the_account.ref

    Passes when there is exactly one local account (`username`, `ACCOUNT_OF_LAST_RESORT` when set) and
    `aaa authentication ssh console` and `serial console` use an AAA server group with `LOCAL` as
    fallback. The account's privilege level is not checked.
    """
    ACCOUNT_OF_LAST_RESORT = None  # the one local account allowed; None accepts any one account

    def asa(text):
        """The ASA configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `aaa-server GROUP (inside) host 10.1.48.10` ->
        [['key *****', []]]. Comments (`!`), `:` header lines and blank lines are left out.
        """
        tree = []
        stack = [(-1, tree)]
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(('!', ':')):
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = asa(str(configuration or ''))
    if not any(line.startswith(('ASA Version', 'hostname')) for line, _ in tree):
        pytest.skip('no ASA running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    accounts = sorted({line.split()[1] for line in lines('username') if len(line.split()) > 1})
    assert accounts, 'no local account (username): there is no account of last resort'
    assert len(accounts) == 1, \
        f"{len(accounts)} local accounts ({', '.join(accounts)}): only one account of last resort is allowed"
    if ACCOUNT_OF_LAST_RESORT is not None:
        assert accounts[0] == ACCOUNT_OF_LAST_RESORT, \
            f'local account {accounts[0]} is not the account of last resort {ACCOUNT_OF_LAST_RESORT}'
    for method in ('ssh', 'serial'):
        auth = lines(f'aaa authentication {method} console')
        assert auth, f'no aaa authentication {method} console: {method} logins use no authentication server'
        words = auth[0].split()
        assert words[4:5] and words[4] != 'LOCAL', f"'{auth[0]}': {method} logins use no authentication server"
        assert words[5:6] == ['LOCAL'], f"'{auth[0]}': no LOCAL fallback, the account of last resort can't log in"
