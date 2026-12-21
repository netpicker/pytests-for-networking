import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_217342_protect_against_known_types_of_denial_of_service',
    platform=['juniper_junos'],
)
def rule_v_217342_protect_against_known_types_of_denial_of_service(configuration):
    """V-217342 (JUNI-ND-001210, CAT II): The Juniper router must be configured to protect against known types of
    Denial of Service (DoS) attacks by employing organization-defined security safeguards.

    Juniper Router NDM STIG V3R2 (30 Jan 2025).
    Check and fix text: rule_v_217342_protect_against_known_types_of_denial_of_service.ref

    Passes when lo0 unit 0 family inet has an input filter, defined under `firewall`, with a term that polices
    traffic with a policer defined under `firewall policer`. Whether the policers fit the organization's safeguards
    is not checked.
    """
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

    def lo0_filters():
        """The input filters on lo0 unit 0 family inet, each with its definition (None when not defined)."""
        applied = node('interfaces', 'lo0', 'unit', '0', 'family', 'inet', 'filter')
        defined = {**node('firewall', 'filter'), **node('firewall', 'family', 'inet', 'filter')}
        return {name: defined.get(name) for name in [*applied.get('input', {}), *applied.get('input-list', {})]}

    required('interfaces')
    filters = lo0_filters()
    assert filters, 'lo0 unit 0 family inet has no input filter to protect the routing engine (CoPP)'
    missing = [name for name, definition in filters.items() if definition is None]
    assert not missing, f"input filter {', '.join(missing)} on lo0 is not defined under firewall"
    policers = [policer for definition in filters.values() for term in definition.get('term', {}).values()
                for policer in term.get('then', {}).get('policer', {})]
    assert policers, f"no term of lo0 input filter {', '.join(filters)} rate-limits traffic with a policer"
    undefined = [policer for policer in policers if policer not in node('firewall', 'policer')]
    assert not undefined, f"policer {', '.join(undefined)} is not defined under firewall"
