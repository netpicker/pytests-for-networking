import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_253884_enforce_approved_authorizations_for_controlling',
    platform=['juniper_junos'],
)
def rule_v_253884_enforce_approved_authorizations_for_controlling(configuration):
    """V-253884 (JUEX-NM-000070, CAT II): The Juniper EX switch must be configured to enforce approved authorizations
    for controlling the flow of management information within the network device based on information flow control
    policies.

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253884_enforce_approved_authorizations_for_controlling.ref

    Passes when an input filter on unit 0 family inet of a management interface (`MANAGEMENT_INTERFACES`, lo0 included),
    defined under `firewall`, has a term that accepts SSH (`port` or `destination-port` ssh or 22) only from a
    `source-address` or `source-prefix-list`. Whether the filter covers all management traffic, and family inet6, is not
    checked.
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

    required('interfaces')
    filters = management_filters()
    assert filters, f"no input filter on {', '.join(MANAGEMENT_INTERFACES)} to restrict management access"
    missing = [name for name, definition in filters.items() if definition is None]
    assert not missing, f"input filter {', '.join(missing)} is not defined under firewall"

    def restricts_ssh(term):
        match = term.get('from', {})
        ports = {*match.get('port', {}), *match.get('destination-port', {})}
        return (bool(ports & {'ssh', '22'}) and bool({'source-address', 'source-prefix-list'} & set(match))
                and 'accept' in term.get('then', {}))

    assert any(restricts_ssh(term) for definition in filters.values()
               for term in definition.get('term', {}).values()), \
        f"no term of input filter {', '.join(filters)} limits SSH to management source addresses"
