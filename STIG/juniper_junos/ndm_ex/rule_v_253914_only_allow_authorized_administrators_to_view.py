import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@high(
    name='rule_v_253914_only_allow_authorized_administrators_to_view',
    platform=['juniper_junos'],
)
def rule_v_253914_only_allow_authorized_administrators_to_view(configuration):
    """V-253914 (JUEX-NM-000370, CAT I): The Juniper device must be configured to only allow authorized administrators
    to view or change the device configuration, system files, and other files stored either in the device or on
    removable media (such as a flash drive).

    Juniper EX Series Switches NDM STIG V2R5 (01 Jul 2026).
    Check and fix text: rule_v_253914_only_allow_authorized_administrators_to_view.ref

    Junos log files can only be read by root and users with the `maintenance` permission unless `world-readable` is set.
    Fails on `world-readable` in `system syslog archive` or the `archive` of a syslog file. Login class permissions are
    checked by V-253896 to V-253899.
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

    def words(here):
        """All words of a configuration statement and the statements under it."""
        return {key for key, child in here.items() for key in (key, *words(child))}

    required('system')
    syslog = node('system', 'syslog')
    failures = []
    if 'world-readable' in words(syslog.get('archive', {})):
        failures.append('system syslog archive is world-readable')
    for name, settings in syslog.get('file', {}).items():
        if 'world-readable' in words(settings.get('archive', {})):
            failures.append(f'syslog file {name} is world-readable')
    assert not failures, '; '.join(failures) + ': set no-world-readable'
