"""Scaffold Netpicker rules from a DISA STIG (XCCDF) for one platform and STIG module.

For every STIG rule (V-ID) it writes, under STIG/<platform>/<module>/:

- rule_v_<vid>_<slug>.ref: the STIG's identification, check and fix text (always rewritten, so a new
  STIG release updates them)
- rule_v_<vid>_<slug>.py: a stub that skips with "not implemented yet" (only when the rule file is missing)

and tests/STIG/<platform>/<module>/rule_v_<vid>_<slug>.yml: a YAML rule-test skeleton (only when missing).

Rules already implemented are never overwritten, so the script can be run again on a new STIG release:
new V-IDs get stubs, and the .ref files follow the new text. Rules whose V-ID left the STIG are listed.

Usage:
    python tools/stig_scaffold.py <xccdf.xml> <platform> <module> [--stig-name "..."]

    python tools/stig_scaffold.py U_FN_FortiGate_Firewall_NDM_STIG_V1R6_Manual-xccdf.xml fortinet ndm

Download STIGs from https://www.cyber.mil/stigs/downloads (the zip holds the *-xccdf.xml file).
"""
import argparse
import re
import textwrap
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

NS = {'x': 'http://checklists.nist.gov/xccdf/1.1'}
ROOT = Path(__file__).resolve().parent.parent
CAT = {'high': 'CAT I', 'medium': 'CAT II', 'low': 'CAT III'}
TRAILING = {'a', 'an', 'and', 'as', 'at', 'be', 'by', 'for', 'from', 'in', 'of', 'on', 'or', 'that', 'the', 'to',
            'which', 'with'}  # dropped from the end of a cut-off slug


@dataclass
class StigRule:
    vid: str          # V-234162
    stig_id: str      # FGFW-ND-000005
    severity: str     # high / medium / low
    title: str
    check: str
    fix: str

    @property
    def cat(self) -> str:
        return CAT[self.severity]

    @property
    def name(self) -> str:
        return f'rule_v_{self.vid[2:]}_{slug(self.title)}'


@dataclass
class Stig:
    title: str        # Fortinet FortiGate Firewall NDM Security Technical Implementation Guide
    version: str      # V1R6
    date: str         # 30 Sep 2026
    rules: list[StigRule]

    @property
    def label(self) -> str:
        return f"{self.title.replace('Security Technical Implementation Guide', 'STIG')} {self.version} ({self.date})"


def _text(node: ET.Element | None) -> str:
    return (node.text or '').strip() if node is not None else ''


def read_xccdf(path: Path) -> Stig:
    root = ET.parse(path).getroot()
    release = _text(root.find("x:plain-text[@id='release-info']", NS))  # Release: 6 Benchmark Date: 30 Sep 2026
    match = re.search(r'Release:\s*(\d+)\s+Benchmark Date:\s*(.+)', release)
    version = f"V{_text(root.find('x:version', NS))}R{match.group(1) if match else '?'}"
    rules = []
    for group in root.findall('x:Group', NS):
        rule = group.find('x:Rule', NS)
        rules.append(StigRule(
            vid=group.get('id'),
            stig_id=_text(rule.find('x:version', NS)),
            severity=rule.get('severity'),
            title=_text(rule.find('x:title', NS)),
            check=_text(rule.find('x:check/x:check-content', NS)),
            fix=_text(rule.find('x:fixtext', NS)),
        ))
    return Stig(_text(root.find('x:title', NS)), version, match.group(2).strip() if match else '?', rules)


def slug(title: str, limit: int = 50) -> str:
    """'The FortiGate device must enforce a minimum 15-character password length.' -> 'enforce_a_minimum_15...'

    A leading 'be configured to/with' is dropped: 'The Juniper router must be configured to enforce ...' ->
    'enforce_...'.
    """
    title = re.sub(r'^If [^,]*, ', '', title)  # 'If MFA is not available and passwords must be used, the ...'
    text = title.split(' must ', 1)[-1].lower()
    text = re.sub(r'^be configured (to|with) ', '', text)  # Juniper: 'must be configured to enforce ...'
    words = re.findall(r'[a-z0-9]+', text)
    out = ''
    for word in words:
        if out and len(out) + len(word) + 1 > limit:
            break
        out = f'{out}_{word}' if out else word
    while '_' in out and out.rsplit('_', 1)[1] in TRAILING:
        out = out.rsplit('_', 1)[0]
    return out


def _block(label: str, text: str) -> str:
    lines = [line.rstrip() for line in text.splitlines()]
    lines = [line for i, line in enumerate(lines) if line or (i and lines[i - 1])]  # collapse blank runs
    body = textwrap.indent('\n'.join(lines), ' ' * 18).lstrip()
    return f'    {label:<14}{body}\n'


def ref_text(stig: Stig, rule: StigRule, name: str) -> str:
    return (f'.{name}:\n\n'
            f'    STIG:         {stig.label}\n'
            f'                  {rule.vid} / {rule.stig_id} / {rule.cat}\n'
            f'                  {rule.title}\n\n'
            + _block('Check:', rule.check) + '\n'
            + _block('Remediation:', rule.fix) + '\n.\n')


def stub_text(stig: Stig, rule: StigRule, platform: str) -> str:
    return f'''import pytest
from comfy.compliance import critical, high, low, medium  # noqa: F401  (severity editable in the rule drawer)


@{rule.severity}(
    name='{rule.name}',
    platform=['{platform}'],
)
def {rule.name}(configuration):
    """{rule.vid} ({rule.stig_id}, {rule.cat}): {rule.title}

    {stig.label}.
    Check and fix text: {rule.name}.ref
    """
    pytest.skip('not implemented yet')
'''


def yaml_text(rule: StigRule, platform: str) -> str:
    return f'''defaults:
  devices:
    - platform: {platform}

tests:
  {rule.name}:
    - outcome: OK
      configuration: ""
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('xccdf', type=Path)
    parser.add_argument('platform', help='Netpicker platform, e.g. fortinet')
    parser.add_argument('module', help='STIG module folder, e.g. ndm')
    args = parser.parse_args()

    stig = read_xccdf(args.xccdf)
    rule_dir = ROOT / 'STIG' / args.platform / args.module
    test_dir = ROOT / 'tests' / 'STIG' / args.platform / args.module
    for folder in (rule_dir, test_dir):
        folder.mkdir(parents=True, exist_ok=True)
        for package in [folder, *folder.parents]:
            if package == ROOT:
                break
            (package / '__init__.py').touch()

    created = 0
    for rule in stig.rules:
        existing = list(rule_dir.glob(f'rule_v_{rule.vid[2:]}_*.py'))
        name = existing[0].stem if existing else rule.name  # keep the name of a rule written for an older title
        (rule_dir / f'{name}.ref').write_text(ref_text(stig, rule, name))
        if not existing:
            (rule_dir / f'{rule.name}.py').write_text(stub_text(stig, rule, args.platform))
            created += 1
        elif existing[0].stem != rule.name:
            print(f'{rule.vid}: title changed, rule is {existing[0].name}, STIG title gives {rule.name}')
        test = test_dir / f'{rule.name}.yml'
        if not test.exists() and not list(test_dir.glob(f'rule_v_{rule.vid[2:]}_*.yml')):
            test.write_text(yaml_text(rule, args.platform))

    vids = {rule.vid[2:] for rule in stig.rules}
    for path in sorted(rule_dir.glob('rule_v_*.py')):
        if path.stem.split('_')[2] not in vids:
            print(f'{path.name}: its V-ID is not in {stig.label} any more')
    print(f'{stig.label}: {len(stig.rules)} rules, {created} new stubs in {rule_dir.relative_to(ROOT)}')


if __name__ == '__main__':
    main()
