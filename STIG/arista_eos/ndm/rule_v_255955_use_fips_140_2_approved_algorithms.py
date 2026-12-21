import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_255955_use_fips_140_2_approved_algorithms',
    platform=['arista_eos'],
)
def rule_v_255955_use_fips_140_2_approved_algorithms(configuration):
    """V-255955 (ARST-ND-000470, CAT I): The Arista network device must use FIPS 140-2 approved algorithms for
    authentication to a cryptographic module.

    Arista MLS EOS 4.X NDM STIG V2R2 (02 Apr 2025).
    Check and fix text: rule_v_255955_use_fips_140_2_approved_algorithms.ref

    Passes when `management security` enables an entropy source (`entropy source hardware` or `haveged`) and
    `management ssh` has `fips restrictions`. That the SSH host key was regenerated afterwards (`reset ssh hostkey
    rsa`) does not show in the configuration.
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

    failures = []
    entropy = [line for _, children in commands('management security') for line in lines('entropy source', children)
               if {'hardware', 'haveged'} & set(line.split()[2:])]
    if not entropy:
        failures.append('management security has no entropy source hardware or haveged')
    if not any(lines('fips restrictions', children) for _, children in commands('management ssh')):
        failures.append('management ssh has no fips restrictions')
    assert not failures, '; '.join(failures)
