import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_223233_configure_the_control_plane_to_protect_against',
    platform=['juniper_junos'],
)
def rule_v_223233_configure_the_control_plane_to_protect_against(configuration):
    """V-223233 (JUSX-DM-000162, CAT II): The Juniper SRX Services Gateway must configure the control plane to protect
    against or limit the effects of common types of Denial of Service (DoS) attacks on the device itself by configuring
    applicable system options and internet-options.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223233_configure_the_control_plane_to_protect_against.ref

    Passes when `system` has the statements in `SYSTEM_OPTIONS` and `system internet-options` those in
    `INTERNET_OPTIONS`, the settings of the STIG's fix.
    """
    SYSTEM_OPTIONS = ('no-redirects', 'no-ping-record-route', 'no-ping-time-stamp')
    INTERNET_OPTIONS = ('icmpv4-rate-limit', 'icmpv6-rate-limit', 'no-ipip-path-mtu-discovery', 'no-source-quench',
                        'tcp-drop-synfin-set', 'no-ipv6-path-mtu-discovery', 'no-tcp-reset')

    def junos(text):
        """The Junos configuration (`show configuration`, brace format) as a tree of dicts, one level per word.

        `host 10.0.0.1 { any info; }` under `system syslog` is tree['system']['syslog']['host']['10.0.0.1'],
        which is {'any': {'info': {}}}; a list `[ a b ]` gives one key per member. Inactive statements are left
        out. Groups named by apply-groups are merged in after the statements configured locally, so a local value
        comes first.
        """
        tokens = re.findall(r'"(?:\\.|[^"\\])*"|/\*.*?\*/|#[^\n]*|[{};\[\]]|[^\s{};\[\]"]+', text, re.S)
        tree = {}
        stack, words, members = [tree], [], None
        for token in tokens:
            if token[0] == '#' or token.startswith('/*') or token == ']':
                continue
            if token == '[':
                members = []
            elif token in (';', '{'):
                here = stack[-1]
                if here is not None and words and words[0] != 'inactive:':
                    for word in words:
                        if word != 'protect:':
                            here = here.setdefault(word, {})
                    for member in members or []:
                        here.setdefault(member, {})
                else:
                    here = None
                if token == '{':
                    stack.append(here)
                words, members = [], None
            elif token == '}':
                if len(stack) > 1:
                    stack.pop()
            else:
                word = token[1:-1] if token[0] == '"' else token
                (words if members is None else members).append(word)

        def merge(here, group):
            for key, child in group.items():
                if not key.startswith('<') and key not in ('apply-groups', 'apply-groups-except'):
                    merge(here.setdefault(key, {}), child)

        def inherit(here, path):
            for name in here.get('apply-groups', {}):
                group = tree.get('groups', {}).get(name, {})
                for key in path:
                    group = group.get(key, {})
                merge(here, group)
            for key, child in here.items():
                if path or key != 'groups':
                    inherit(child, path + [key])

        inherit(tree, [])
        return tree

    tree = junos(str(configuration or ''))

    def node(*path):
        """The configuration under a path of words, or {} when the configuration doesn't have it."""
        here = tree
        for key in path:
            here = here.get(key, {})
        return here

    def required(*path):
        """The configuration under a path; skips the rule when the backup doesn't have it."""
        found = node(*path)
        if not found:
            pytest.skip(f"no '{' '.join(path)}' in the configuration: back up the device first")
        return found

    def value(here, key, default=None):
        """The value of `key <value>;` (the local one when a group sets it too), or the Junos default."""
        return next(iter(here.get(key, {})), default)

    system = required('system')
    missing = [option for option in SYSTEM_OPTIONS if option not in system]
    missing += [f'internet-options {option}' for option in INTERNET_OPTIONS
                if option not in system.get('internet-options', {})]
    assert not missing, f"DoS protection not configured under system: {', '.join(missing)}"
