import re

import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@low(
    name='rule_v_229021_allow_only_the_information_system_security_manager',
    platform=['juniper_junos'],
)
def rule_v_229021_allow_only_the_information_system_security_manager(configuration):
    """V-229021 (JUSX-DM-000039, CAT III): The Juniper SRX Services Gateway must allow only the information system
    security manager (ISSM) (or administrators/roles appointed by the ISSM) to select which auditable events are to be
    generated and forwarded to the syslog and/or local logs.

    Juniper SRX Services Gateway NDM STIG V3R3 (30 Jan 2025).
    Check and fix text: rule_v_229021_allow_only_the_information_system_security_manager.ref

    Users of a class outside `AUTHORIZED_CLASSES` (the ISSM and the roles the ISSM appointed) must not be able to change
    `system syslog`: the permission `all` or `system-control` grants it unless the class has a matching
    `deny-configuration`, and `allow-configuration` grants it to a class with `configure`.
    """
    AUTHORIZED_CLASSES = ('super-user', 'audit-admin')  # login classes the ISSM authorized to change the syslog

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

    def matches(login_class, statement, text):
        """Whether a regular expression of the login class's `statement` (or `statement-regexps`) matches text."""
        for pattern in [*login_class.get(statement, {}), *login_class.get(f'{statement}-regexps', {})]:
            try:
                if re.search(pattern, text):
                    return True
            except re.error:
                if pattern in text:
                    return True
        return False

    def permissions(class_name):
        """The permission flags of a login class; the predefined classes have fixed ones."""
        predefined = {'super-user': {'all'}, 'operator': {'clear', 'network', 'reset', 'trace', 'view'},
                      'read-only': {'view'}, 'unauthorized': set()}
        if class_name in predefined:
            return predefined[class_name]
        return set(node('system', 'login', 'class', class_name).get('permissions', {}))

    def may_configure(class_name, path):
        """Whether users of the login class may change the configuration under `path`, e.g. 'system syslog'."""
        login_class = node('system', 'login', 'class', class_name)
        granted = permissions(class_name)
        if not granted & {'all', 'configure'}:
            return False
        if matches(login_class, 'allow-configuration', path):
            return True
        return bool(granted & {'all', 'system-control'}) and not matches(login_class, 'deny-configuration', path)

    required('system')
    users = node('system', 'login', 'user')
    if not users:
        pytest.skip('no login users in the configuration: not applicable')
    failures = [f"user {name} (class {value(user, 'class')})" for name, user in users.items()
                if value(user, 'class') not in AUTHORIZED_CLASSES
                and may_configure(value(user, 'class'), 'system syslog')]
    assert not failures, \
        f"{', '.join(failures)} can change the syslog configuration: add deny-configuration \"system syslog\" " \
        f"to the class, or add the class to AUTHORIZED_CLASSES"
