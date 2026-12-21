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

49 rules: 44 checked from the configuration, 5 manual (skipped with "manual check: …"). 7 rules are CAT I (`high`).

The Juniper EX Series Switches NDM STIG (module `ndm_ex`) and the Juniper SRX Services Gateway NDM STIG (module
`ndm_srx`) are described [below](#juniper-ex-series-switches-ndm-stig).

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
- V-220142: checks that `system master-password` is in the configuration.

## Manual checks

V-217332 (log storage capacity), V-217349 (locally developed list of auditable events), V-217351 (configuration
backups: Netpicker backups don't show in the configuration), V-217352 (DoD-approved certificate authority),
V-220143 (Junos release supported by Juniper).

# Juniper EX Series Switches NDM STIG

Netpicker rules for the **Juniper EX Series Switches NDM STIG, Version 2, Release 5** (benchmark date 01 Jul 2026,
DISA package `U_Juniper_EX_Switches_Y26M07_STIG.zip`), module `ndm_ex`, platform `juniper_junos`. They read
`show configuration` and parse it the same way as the Router NDM rules (apply-groups, `inactive:`, comments).
The package also holds the EX L2S and RTR STIGs, not covered here.

55 rules: 50 checked from the configuration, 5 manual. 13 rules are CAT I (`high`).

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `CONNECTION_LIMIT_MAX`   | V-253878 | `1` | SSH (and NETCONF over SSH) connection-limit: 1 or the value documented in the SSP |
| `AUTHORIZED_CLASSES`     | V-253896 | `('super-user', 'audit-admin')` | login classes allowed to change `system syslog` |
| `AUTHORIZED_CLASSES`     | V-253897, -898, -899, -922, -940 | `('super-user',)` | login classes allowed to run `file delete`, `clear log`, `request system software` |
| `ACCOUNT_OF_LAST_RESORT` | V-253901 | `None` | the one local account allowed; `None` accepts any one account |
| `PROHIBITED`             | V-253900 | `finger`, `telnet`, `xnm-clear-text`, `ftp`, `tftp-server` | add services the site doesn't need |
| `IDLE_TIMEOUT_MAX`       | V-253913 | `5` | minutes |
| `MANAGEMENT_INTERFACES`  | V-253884, -930 | `me0`, `em0`, `fxp0`, `vme`, `lo0` | interfaces whose input filters are checked |
| `ALGORITHMS`             | V-253926 | `md5`, `sha1`, `sha256` | NTP key types (MD5 is in the STIG's example) |
| `FIPS_CIPHERS`, `FIPS_MACS`, `FIPS_KEY_EXCHANGE`, `FIPS_AUTHENTICATION` | V-253911, -925, -928, -929 | AES, SHA-2 MACs, ECDH, SHA | accepted algorithms |

## Where the rules differ from the STIG check text

- Role rules (V-253883, -916, -923, -947): every login user needs a class that is predefined or defined under
  `system login class`; whether the permissions fit the organization is not checked.
- Login class rules (V-253896 to -899, -922, -940) work like the Router ones: `system syslog` changes, `file
  delete`, `clear log` (permission `clear`) and `request system software add`.
- V-253889 to -894 (content of the audit records): Junos messages carry type, time, place, source, outcome and
  user; the rules pass when a syslog file or host logs `any` at level info or more.
- V-253884, -930: an input filter on a management interface or lo0 (family inet) must accept SSH only from
  management addresses, and police traffic with a defined policer; V-253930 also needs SSH `connection-limit` and
  `rate-limit`. Family inet6 is not checked.
- V-253901: also fails on SSH `root-login allow` or `deny-password`; not set is the Junos default `deny`.
- V-253909: needs `minimum-character-changes` 8 (`minimum-changes` counts character sets, not positions).
- V-253910, -911: fail on password `format md5`/`des` and MD5/DES hashes; V-253911 also needs SSH `ciphers`,
  `macs` and `key-exchange` set to FIPS algorithms. `system rng` is not checked.
- V-253914: fails on `world-readable` syslog archives (Junos default is not world-readable).
- V-253918: needs a syslog host; the organization's storage requirement is not checked.
- V-253919: passes with `chassis disk-partition /var` levels high and full, or `snmp health-monitor`.
- V-253929: checks SSH ciphers and key exchange only; SNMP is covered by V-253925 and -928.
- V-253941: `authentication-order` must start with `radius` or `tacplus` with a server of that method (one is
  enough; V-253944 requires two syslog servers).

## Manual checks

V-253939 (locally developed list of auditable events), V-253942 (configuration backups), V-253943 (DoD-approved
certificate authority), V-253945 (Junos release supported by Juniper), V-253946 (changing the account of last
resort password when administrators leave).

# Juniper SRX Services Gateway NDM STIG

Netpicker rules for the **Juniper SRX Services Gateway NDM STIG, Version 3, Release 3** (benchmark date 30 Jan
2025, DISA package `U_Juniper_SRX_SG_Y25M01_STIG.zip`), module `ndm_srx`, platform `juniper_junos`. Same parsing as
the Router and EX rules. The package also holds the SRX ALG, IDPS and VPN STIGs, not covered here.

68 rules: 64 checked from the configuration, 4 manual. 8 rules are CAT I (`high`).

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `CONNECTION_LIMIT_MAX`   | V-223180 | `10` | SSH connection-limit |
| `RATE_LIMIT_MAX`         | V-223234 | `4` | SSH connections per minute |
| `AUTHORIZED_CLASSES`     | V-229021 | `('super-user', 'audit-admin')` | login classes allowed to change `system syslog` |
| `AUTHORIZED_CLASSES`     | V-223202, V-223213 | `('super-user',)`, `()` | classes allowed to install software, to start a shell |
| `ACCOUNT_OF_LAST_RESORT` | V-223215 | `None` | the documented account of last resort; `None` accepts any one account |
| `IDLE_TIMEOUT_MAX`       | V-223231 | `10` | minutes |
| `ROLLBACKS_MIN`          | V-223204 | `5` | organization-defined number of rollbacks |
| `ALLOWED_SERVICES`, `MANAGEMENT_ZONES` | V-223228 | `('ssh',)`, `None` | host-inbound system-services allowed, and the zones that may have them |
| `SYSTEM_OPTIONS`, `INTERNET_OPTIONS` | V-223233 | the STIG's fix | required DoS settings |
| `PROHIBITED`             | V-223208 | `finger`, `telnet`, `xnm-clear-text`, `ftp`, `tftp-server` | add what the PPSM CAL doesn't allow |
| `CHASSIS_OIDS`           | V-229027 | `jnxChassisTraps`, `.1` | notify-filter OIDs that send chassis traps |
| `FIPS_MACS`, `FIPS_CIPHERS`, `FIPS_KEY_EXCHANGE`, `STRONG_AUTHENTICATION` | V-223225, -227, -224 | SHA-2 MACs, AES, ECDH, SHA-256+ | accepted algorithms |

## Where the rules differ from the STIG check text

- Syslog host rules: V-223181 to -184, -192, -193 need a syslog host with `change-log` (or `any`) at info;
  V-223194 a host with `any info`; V-223187, -191, -195, -196, -197 a host with `any any`, as the check text says
  (local files are checked by V-229023).
- Console rules: V-223199, V-229028 need `system syslog user` with `daemon critical`, V-229022 `daemon alert`,
  V-229019 `change-log info`; V-229015 to -018 need `change-log info` to a user, a host and a file.
- V-223186: users need a class defined under `system login class`; only the template user `remote` may have the
  predefined `unauthorized`.
- V-223188: only `tries-before-disconnect` 3 or fewer (no lockout period in this STIG).
- V-223198: every local syslog file needs an `archive size`; the size itself is not checked.
- V-223203: each family configured on lo0 unit 0 needs a defined input filter; skips when lo0 is not configured.
- V-223204: Junos keeps 49 rollbacks when `max-configuration-rollbacks` is not set.
- V-223206, V-229024: a RADIUS or TACACS+ server; V-229025 also needs `authentication-order` to start with it;
  V-229026 fails when `authentication-order` includes `password`.
- V-223211, -224, -226: SNMPv1/v2c (`community`, `trap-group`) fails; V-223224 needs `authentication-sha256` or
  stronger; skip when SNMP is not configured.
- V-223212: not setting `root-login` passes (Junos default `deny`).
- V-223213: no login user may run `start shell` (permission `all` or `shell` without a matching deny).
- V-223216: needs SSH `macs` set; V-223225 checks that they are FIPS-validated, so `hmac-sha1` from the
  V-223216 fix fails there.
- V-223218: `change-type character-sets` must be set explicitly.
- V-223223: password `format` `sha256` or `sha512` (not set is SHA-2).
- V-223228: system-services other than SSH, or `all`, fail in every zone and zone interface.
- V-223236: reads the release from the `version` statement of the configuration (12.1X46 or later).
- V-229027: passes only on SNMPv3 chassis traps; sites that alert on component changes another way fail.

## Manual checks

V-223207 (DoD-approved PKI), V-223235 (service redundancy, required only by organization policy), V-229014
(organization-defined triggers for automated logout), V-229029 (users authorized to view the logs).
