import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253930_protect_against_known_types_of_denial_of_service',
    platform=['juniper_junos'],
)
def rule_v_253930_protect_against_known_types_of_denial_of_service(configuration):
    """V-253930 (JUEX-NM-000530, CAT II): The Juniper EX switch must be configured to protect against known types of
    denial-of-service (DoS) attacks by employing organization-defined security safeguards.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253930_protect_against_known_types_of_denial_of_service.ref

    Passes when SSH (and NETCONF over SSH when it is enabled) has a `connection-limit` and a `rate-limit`, and an input
    filter on a management interface (`MANAGEMENT_INTERFACES`, lo0 included) polices traffic with a policer defined
    under `firewall policer`. Whether the limits fit the organization's safeguards is not checked.
    """
    MANAGEMENT_INTERFACES = ('me0', 'em0', 'fxp0', 'vme', 'lo0')  # out-of-band management and loopback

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

    def management_filters():
        """The input filters on unit 0 family inet of the management interfaces, each with its definition (None
        when not defined)."""
        defined = {**node('firewall', 'filter'), **node('firewall', 'family', 'inet', 'filter')}
        found = {}
        for interface in MANAGEMENT_INTERFACES:
            applied = node('interfaces', interface, 'unit', '0', 'family', 'inet', 'filter')
            for name in [*applied.get('input', {}), *applied.get('input-list', {})]:
                found[name] = defined.get(name)
        return found

    required('system')
    failures = []
    services = node('system', 'services')
    methods = {'ssh': services.get('ssh'), 'netconf ssh': services.get('netconf', {}).get('ssh')}
    for name, settings in methods.items():
        for setting in ('connection-limit', 'rate-limit'):
            if settings is not None and value(settings, setting) is None:
                failures.append(f'{name} {setting} is not set')
    filters = management_filters()
    policers = [policer for definition in filters.values() if definition
                for term in definition.get('term', {}).values() for policer in term.get('then', {}).get('policer', {})]
    if not policers:
        failures.append(f"no input filter on {', '.join(MANAGEMENT_INTERFACES)} rate-limits traffic with a policer")
    failures += [f'policer {policer} is not defined under firewall' for policer in policers
                 if policer not in node('firewall', 'policer')]
    assert not failures, '; '.join(failures)
