import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255948_enforce_approved_authorizations_for_controlling',
    platform=['arista_eos'],
)
def rule_v_255948_enforce_approved_authorizations_for_controlling(configuration):
    """V-255948 (ARST-ND-000110, CAT II): The Arista network device must enforce approved authorizations for
    controlling the flow of management information within the network device based on information flow control
    policies.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255948_enforce_approved_authorizations_for_controlling.ref

    Passes when `management ssh` applies an inbound ACL (`ip access-group <acl> [vrf <vrf>] in`, or `ipv6
    access-group`). Every applied ACL must be defined, and none of its `permit` entries may have the source `any`.
    Whether the permitted hosts are the management network is not checked.
    """

    def eos(text):
        """The EOS configuration (`show running-config`) as a tree: a list of [line, children] pairs.

        A line's children are the lines indented under it: `management ssh` -> [['idle-timeout 10', []], ...].
        Comments (`!`) and blank lines are left out. A banner is one line, `banner login`, with its text (up to
        `EOF`) as child.
        """
        tree = []
        stack = [(-1, tree)]
        lines = iter(text.splitlines())
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!'):
                continue
            if line in ('banner login', 'banner motd'):
                body = []
                for following in lines:
                    if following.strip() == 'EOF':
                        break
                    body.append(following)
                tree.append([line, [['\n'.join(body).strip(), []]]])
                stack = [(-1, tree)]
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            node = [line, []]
            stack[-1][1].append(node)
            stack.append((indent, node[1]))
        return tree

    tree = eos(str(configuration or ''))
    if not any(line.split()[0] in ('hostname', 'interface', 'management', 'username', 'end') for line, _ in tree):
        pytest.skip('no EOS running-config in the backup: back up the device first')

    def commands(prefix, under=None):
        """The [line, children] of the commands that start with the words `prefix`, at the top level or `under`."""
        words = prefix.split()
        return [node for node in (tree if under is None else under) if node[0].split()[:len(words)] == words]

    def lines(prefix, under=None):
        """The command lines that start with the words `prefix`, at the top level or `under` a command."""
        return [line for line, _ in commands(prefix, under)]

    def walk(nodes):
        """Every line of `nodes` and the lines nested under them."""
        for line, children in nodes:
            yield line
            yield from walk(children)

    def acls():
        """{name: [entry, ...]} of the `ip access-list` and `ipv6 access-list` definitions (remarks left out).
        A standard ACL is marked: {'MGMT': ...} for `ip access-list standard MGMT` gets the key ('MGMT', True)."""
        found = {}
        for family in ('ip', 'ipv6'):
            for line, children in commands(f'{family} access-list'):
                words = line.split()
                found[words[-1]] = (words[2] == 'standard',
                                    [entry for entry, _ in children if 'remark' not in entry.split()[:2]])
        return found

    def action(entry):
        """The words of an ACL entry without its sequence number: ['permit', 'ip', '10.1.12.0/24', 'any']."""
        words = entry.split()
        return words[1:] if words[0].isdigit() else words

    applied = []
    for _, children in commands('management ssh'):
        applied += [line.split()[2] for line in walk(children)
                    if line.split()[:2] in (['ip', 'access-group'], ['ipv6', 'access-group']) and line.endswith(' in')]
    assert applied, 'no inbound ACL on management ssh (ip access-group <acl> in)'
    defined = acls()
    failures = []
    for name in applied:
        if name not in defined:
            failures.append(f'management ssh: ACL {name} is not defined')
            continue
        standard, entries = defined[name]
        source = 1 if standard else 2
        failures += [f"management ssh: ACL {name} permits any source: '{entry}'" for entry in entries
                     if action(entry)[:1] == ['permit'] and action(entry)[source:source + 1] == ['any']]
    assert not failures, '; '.join(failures)
