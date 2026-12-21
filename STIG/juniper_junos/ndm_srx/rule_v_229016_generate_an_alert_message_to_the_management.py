import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@medium(
    name='rule_v_229016_generate_an_alert_message_to_the_management',
    platform=['juniper_junos'],
)
def rule_v_229016_generate_an_alert_message_to_the_management(configuration):
    """V-229016 (JUSX-DM-000020, CAT II): The Juniper SRX Services Gateway must generate an alert message to the
    management console and generate a log event record that can be forwarded to the ISSO and designated system
    administrators when the local accounts (i.e., the account of last resort or root account) are modified.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_229016_generate_an_alert_message_to_the_management.ref

    Passes when `change-log` (or `any`) events at level info or more go to the console (`system syslog user`), to a
    syslog host and to a local syslog file.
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

    def logs(facility, level='info', destinations=('file', 'host')):
        """The syslog files and hosts that log `facility` (or `any`) at `level` or with more detail."""
        levels = ('emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'any')
        found = []
        for destination in destinations:
            for name, settings in node('system', 'syslog', destination).items():
                if name == 'other-routing-engine':  # the other routing engine of the router, not a log server
                    continue
                if any(level_ in levels and levels.index(level_) >= levels.index(level)
                       for name_ in (facility, 'any') for level_ in settings.get(name_, {})):
                    found.append(f'{destination} {name}')
        return found

    required('system')
    failures = [destination for destination in ('user', 'host', 'file')
                if not logs('change-log', 'info', (destination,))]
    assert not failures, \
        f"account modification is not logged: no syslog {' or '.join(failures)} gets 'change-log info' (or 'any info')"
