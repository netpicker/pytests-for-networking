import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_223198_allocate_log_storage_capacity_in_accordance',
    platform=['juniper_junos'],
)
def rule_v_223198_allocate_log_storage_capacity_in_accordance(configuration):
    """V-223198 (JUSX-DM-000056, CAT II): For local log files, the Juniper SRX Services Gateway must allocate log
    storage capacity in accordance with organization-defined log record storage requirements so that the log files do
    not grow to a size that causes operational issues.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_223198_allocate_log_storage_capacity_in_accordance.ref

    Passes when every local syslog file has an `archive size` (its own or `system syslog archive`), so files are rotated
    before they grow too large. Whether the size meets the organization-defined requirement is not checked. Skips when
    there are no local syslog files.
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

    required('system')
    syslog = node('system', 'syslog')
    files = syslog.get('file', {})
    if not files:
        pytest.skip('no local syslog files: not applicable')
    if 'size' in syslog.get('archive', {}):
        return
    failures = [name for name, settings in files.items() if 'size' not in settings.get('archive', {})]
    assert not failures, f"syslog file {', '.join(failures)} has no archive size"
