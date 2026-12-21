# Juniper Router NDM STIG

Netpicker rules for the **Juniper Router NDM STIG, Version 3, Release 2** (benchmark date 30 Jan 2025, DISA
package `U_Juniper_Router_Y25M01_STIG.zip`), platform `juniper_junos`. The NDM (Network Device Management) STIG
covers the management plane: login classes and accounts, authentication, logging, NTP, SNMP, SSH and the banner.

The rules read the configuration backup, which for Junos is `show configuration` in brace format. It leaves
out defaults, so a missing statement means the Junos default (for example no `lockout-period`, or the default
SSH MAC and cipher lists). The rules parse the configuration the way Junos applies it:

- groups named by `apply-groups` (at any level) are merged in, and a statement configured locally wins;
  wildcard group entries (`<*>`) and `apply-groups-except` are ignored
- `inactive:` statements are left out
- `## SECRET-DATA` comments and `/* annotations */` are ignored

49 rules: 45 checked from the configuration, 4 manual (skipped with "manual check: …"). 7 rules are CAT I (`high`).

The Juniper SRX Services Gateway NDM STIG and the Juniper EX Switches NDM STIG are separate STIGs, not covered
here.

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `AUTHORIZED_CLASSES`     | V-217318, -319, -336 | `('super-user',)` | login classes the ISSM authorized to delete files and install software |
| `AUTHORIZED_CLASSES`     | V-217317 | `('super-user', 'AUDITOR')` | login classes the ISSM authorized to change the syslog configuration (AUDITOR is the STIG's example class) |
| `ACCOUNT_OF_LAST_RESORT` | V-217321 | `None` | the one local account allowed; `None` accepts any one account |
| `CONNECTION_LIMIT_MAX`, `SESSIONS_PER_CONNECTION_MAX` | V-217305 | `None` | organization-defined SSH limits; `None` only requires them to be set |
| `IDLE_TIMEOUT_MAX`       | V-217328 | `5` | minutes |
| `PROHIBITED`             | V-217320 | `finger`, `telnet`, `xnm-clear-text`, `ftp`, `tftp-server` | add services the site doesn't need, e.g. `netconf` |
| `ALGORITHMS`             | V-217339 | `md5`, `sha1`, `sha256` | NTP key types; MD5 is in the STIG's example |
| `FIPS_MACS`, `FIPS_CIPHERS`, `FIPS_AUTHENTICATION` | V-217322, -340, -341, -337 | SHA-2 MACs, AES ciphers, SHA authentication | accepted algorithms |

## Where the rules differ from the STIG check text

- Login class rules (V-217317, -318, -319, -336): the STIG shows an example class that denies the command or
  configuration; the rules check every `system login user` instead. A user's class may run `file delete` and
  `request system software` with the permission `all` or `maintenance`, and change `system syslog` with `all` or
  `system-control` (or `allow-configuration` with `configure`), unless a `deny-commands` / `deny-configuration`
  regular expression matches. `allow-commands` overrides a deny. Users of a class in `AUTHORIZED_CLASSES` pass.
  Users that only exist on the RADIUS/TACACS+ server and map to a template user are covered through that template.
- Logging rules (V-217306 and the other change-log, authorization and interactive-commands rules): pass when a
  syslog `file` or `host` logs the facility, or `any`, at level `info` or more. `console` and `user` don't count,
  and neither does the host `other-routing-engine` (V-217333, -348, V-220141).
- V-217310: passes when lo0 unit 0 family inet has an input filter with a term that accepts SSH only from a
  `source-address` or `source-prefix-list`; whether the filter covers all management traffic is not checked.
- V-217342: passes when the lo0 input filter polices traffic with a defined policer; whether the policers fit
  the organization's safeguards is not checked. Neither lo0 rule looks at `family inet6`.
- V-217311: passes with `tries-before-disconnect` 3 or fewer and a `lockout-period` of 15 minutes or more.
- V-217321: also fails when `authentication-order` doesn't start with `radius`, `tacplus` or `ldaps`, since the
  local account is then not a last resort. Local accounts are users with an `authentication` block.
- V-217328: users assigned to a predefined class (super-user, operator, read-only) fail, as those classes have no
  idle timeout.
- V-217337, V-217338: SNMPv1/v2c communities fail; skips when SNMP has no community and no SNMPv3 user.
- V-217339: each NTP server needs a `key` that is a defined `authentication-key` and a `trusted-key`.
- V-217350: passes when `authentication-order` starts with `radius` or `tacplus` and two or more servers of those
  methods are configured.
- V-217351: checks `system archival configuration` (`transfer-on-commit` or `transfer-interval`, and
  `archive-sites`). Backups taken by Netpicker don't show in the configuration: disable the rule when they meet
  the requirement.
- V-220142: checks that `system master-password` is in the configuration.

## Manual checks

V-217332 (log storage capacity), V-217349 (locally developed list of auditable events), V-217352 (DoD-approved
certificate authority), V-220143 (Junos release supported by Juniper).
