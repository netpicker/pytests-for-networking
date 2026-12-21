import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_223228_ensure_only_zones_where_management_functionality',
    platform=['juniper_junos'],
)
def rule_v_223228_ensure_only_zones_where_management_functionality(configuration):
    """V-223228 (JUSX-DM-000152, CAT II): For nonlocal maintenance sessions, the Juniper SRX Services Gateway must
    ensure only zones where management functionality is desired have host-inbound-traffic system-services configured.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223228_ensure_only_zones_where_management_functionality.ref

    Checks `host-inbound-traffic system-services` of every security zone and functional zone, and of their interfaces:
    only `ALLOWED_SERVICES` may be allowed (`all` fails), and only in `MANAGEMENT_ZONES` when it is set. Services
    excluded with `except` don't count. Skips when there are no security zones.
    """
    ALLOWED_SERVICES = ('ssh',)  # the STIG allows SSH only; add e.g. 'ping' or 'ntp' if the site requires them
    MANAGEMENT_ZONES = None  # zones allowed to have system-services, e.g. ('management', 'MGMT'); None: any zone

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

    required('system')
    zones = {**{f'functional-zone {name}': zone for name, zone in node('security', 'zones', 'functional-zone').items()},
             **{f'security-zone {name}': zone for name, zone in node('security', 'zones', 'security-zone').items()}}
    if not zones:
        pytest.skip('no security zones in the configuration: not applicable')
    failures = []
    for name, zone in zones.items():
        places = {name: zone, **{f'{name} interface {interface}': settings
                                 for interface, settings in zone.get('interfaces', {}).items()}}
        for place, settings in places.items():
            services = [service for service, options in
                        settings.get('host-inbound-traffic', {}).get('system-services', {}).items()
                        if 'except' not in options]
            if services and MANAGEMENT_ZONES is not None and name.split()[1] not in MANAGEMENT_ZONES:
                failures.append(f"{place} allows system-services {' '.join(services)}, but is not a management zone")
            elif any(service not in ALLOWED_SERVICES for service in services):
                failures.append(f"{place} allows system-services "
                                f"{' '.join(service for service in services if service not in ALLOWED_SERVICES)}")
    assert not failures, '; '.join(failures)
