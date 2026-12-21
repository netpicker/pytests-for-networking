import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_255958_synchronize_internal_system_clocks_using_redundant',
    platform=['arista_eos'],
)
def rule_v_255958_synchronize_internal_system_clocks_using_redundant(configuration):
    """V-255958 (ARST-ND-000600, CAT II): The Arista network device must be configured to synchronize internal
    system clocks using redundant authenticated time sources.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255958_synchronize_internal_system_clocks_using_redundant.ref

    Passes when at least two `ntp server` lines use a `key`, every such key is defined with an accepted algorithm
    (`ntp authentication-key <id> <algorithm>`, `ALGORITHMS`) and trusted (`ntp trusted-key`), and `ntp
    authenticate` (or `ntp authenticate servers`) is on. Servers without a key are not counted.
    """
    ALGORITHMS = ('sha1', 'sha256', 'sha384', 'sha512')  # accepted NTP authentication-key algorithms (not md5)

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

    def trusted():
        """The key ids of `ntp trusted-key`: '12,20-21' -> {12, 20, 21}."""
        ids = set()
        for line in lines('ntp trusted-key'):
            for part in ''.join(line.split()[2:]).split(','):
                first, _, last = part.partition('-')
                if first.isdigit() and (not last or last.isdigit()):
                    ids |= set(range(int(first), int(last or first) + 1))
        return ids

    keys = {}
    for line in lines('ntp authentication-key'):
        words = line.split()
        if len(words) > 3 and words[2].isdigit():
            keys[int(words[2])] = words[3]
    servers = []
    for line in lines('ntp server'):
        words = line.split()
        key = words[words.index('key') + 1] if 'key' in words[:-1] else None
        address = words[4] if words[2] == 'vrf' else words[2]
        servers.append((address, int(key) if key and key.isdigit() else None))
    assert servers, 'no ntp server configured'
    failures = []
    keyed = [(address, key) for address, key in servers if key is not None]
    if len(keyed) < 2:
        failures.append(f'{len(keyed)} authenticated NTP server(s), at least two (primary and secondary) required')
    for address, key in keyed:
        if key not in keys:
            failures.append(f'ntp server {address}: key {key} is not defined')
        elif keys[key] not in ALGORITHMS:
            failures.append(f'ntp server {address}: key {key} uses {keys[key]}, not one of {", ".join(ALGORITHMS)}')
        elif key not in trusted():
            failures.append(f'ntp server {address}: key {key} is not a trusted-key')
    if not lines('ntp authenticate'):
        failures.append('ntp authenticate is not configured')
    assert not failures, '; '.join(failures)
