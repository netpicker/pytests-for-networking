# DISA STIG

Netpicker rules for the DISA [Security Technical Implementation Guides](https://www.cyber.mil/stigs/downloads)
(STIGs), the US DoD hardening baselines. STIGs are public domain, so the rules include their check and fix text.

| Platform    | STIG                                        | Rules | Automated |
|-------------|---------------------------------------------|-------|-----------|
| `fortinet`  | [Fortinet FortiGate Firewall NDM V1R6](fortinet/README.md) | 60 | 49 |
| `juniper_junos` | [Juniper Router NDM V3R2](juniper_junos/README.md) | 49 | 44 |
| `paloalto_panos` | [Palo Alto Networks NDM V3R4](paloalto_panos/README.md) (sunset by DISA) | 35 | 30 |
| `cisco_nxos` | [Cisco NX-OS Switch NDM V3R6](cisco_nxos/README.md) | 42 | 39 |
| `cisco_xe` | [Cisco IOS XE Router NDM V3R5](cisco_xe/README.md) | 42 | 39 |
| `cisco_xe` | [Cisco IOS XE Switch NDM V3R4](cisco_xe/README.md) | 42 | 39 |
| `cisco_xr` | [Cisco IOS XR Router NDM V3R6](cisco_xr/README.md) | 27 | 24 |
| `cisco_asa` | [Cisco ASA NDM V2R5](cisco_asa/README.md) | 47 | 44 |
| `arista_eos` | [Arista MLS EOS 4.X NDM V2R2](arista_eos/README.md) | 21 | 17 |
| `juniper_junos` | [Juniper EX Series Switches NDM V2R5](juniper_junos/README.md#juniper-ex-series-switches-ndm-stig) | 55 | 50 |
| `juniper_junos` | [Juniper SRX Services Gateway NDM V3R3](juniper_junos/README.md#juniper-srx-services-gateway-ndm-stig) | 68 | 64 |
| `f5_bigip` | [F5 BIG-IP TMOS NDM V1R3](f5_bigip/README.md) | 29 | 22 |
| `aruba_os` | [HPE Aruba Networking AOS NDM V1R2](aruba_os/README.md) | 37 | 34 |

## Layout

```
STIG/<platform>/<module>/rule_v_<vid>_<slug>.py    the rule
STIG/<platform>/<module>/rule_v_<vid>_<slug>.ref   STIG check and fix text (shown as the rule's reference)
tests/STIG/<platform>/<module>/rule_v_<vid>_<slug>.yml   YAML rule tests: compliant and non-compliant cases
```

`<module>` is the STIG of the device role: `ndm` (Network Device Management: AAA, logging, NTP, banners,
crypto), and later `alg` (firewall), `rtr` (router), `l2s` (switch) and `idps`. When a platform has several NDM
STIGs, the module names the product: `ndm_router` / `ndm_switch` (IOS XE), `ndm_ex` / `ndm_srx` (Junos; `ndm` is
the Juniper Router NDM STIG).

## Conventions

- One rule per STIG rule (V-ID). The rule name and function name are `rule_v_<vid>_<slug>`, the slug comes from
  the STIG title.
- Severity follows the STIG category: CAT I is `high`, CAT II `medium`, CAT III `low`.
- Rules read the configuration backup (`configuration`) and send no commands to the device.
- Each rule file holds only its rule function, so it is self-contained when copied into Netpicker. flake8 enforces
  this (`NPR001`/`NPR002`, see `lint/flake8_single_rule.py`).
- Site-specific values (authorized administrators, organization-defined limits) are UPPER_CASE constants at the
  top of the rule. Edit them, or the severity, like any other Netpicker rule.
- A rule skips when the backup lacks the section it checks, and when the feature is not used (not applicable).
- STIG rules that the configuration can't show (GUI checks, organization lists, vendor life cycle) are rules that
  skip with "manual check: …", so every V-ID of the STIG is in the policy.

## Adding a platform or a new STIG release

1. Download the STIG zip from https://www.cyber.mil/stigs/downloads and take the `*-xccdf.xml` out of it.
2. Scaffold the rules, `.ref` files and YAML test skeletons:

   ```bash
   python tools/stig_scaffold.py U_..._Manual-xccdf.xml <platform> <module>
   ```

   On a new release this rewrites the `.ref` files, adds stubs for new V-IDs, and lists rules whose V-ID was
   dropped. Rules already written are left alone.
3. Write each rule's check and its YAML tests, then run `./test-rules` and `flake8`.
