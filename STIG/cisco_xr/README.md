# Cisco IOS XR Router NDM STIG

Netpicker rules for the **Cisco IOS XR Router NDM STIG, Version 3, Release 6** (benchmark date 01 Apr 2026, DISA
package `U_Cisco_IOS-XR_Router_Y26M04_STIG.zip`), platform `cisco_xr`. The NDM (Network Device Management) STIG
covers the management plane: accounts, AAA, logging, NTP, SNMP, SSH and the banner.

The rules read the configuration backup, which for IOS XR is `show running-config`. It leaves out defaults, so a
missing command means the IOS XR default (for example no `service timestamps` line means log messages carry the
date and time, no `clock timezone` is UTC, no `exec-timeout` is 10 minutes, no `login authentication` on a line
means the `default` login list). Each rule parses the configuration by indentation (`line default`, `ntp`,
`logging archive`, `aaa group server`, ...); `!` lines are ignored and a `banner` is read up to its closing
delimiter (`^C`, `"`, `#`, ...). A backup without `!! IOS XR Configuration` or `hostname` is skipped.

27 rules: 24 checked from the configuration, 3 manual (skipped with "manual check: …"). 7 rules are CAT I (`high`).

The same DISA package holds the Cisco IOS XR Router RTR (router) V3R3 STIG, not covered here.

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `SESSION_LIMIT_MAX`      | V-216522 | `None` | organization-defined `ssh server session-limit`; `None` only requires one |
| `PROHIBITED`             | V-216529 | small servers, Telnet and TFTP servers, `http client` | services that fail when enabled (the STIG's examples) |
| `CALL_HOME_ALLOWED`      | V-216529 | `False` | `True` for legacy devices that need Call Home for Smart Licensing (the STIG exempts them) |
| `ACCOUNT_OF_LAST_RESORT` | V-216530 | `None` | the one local account allowed; `None` accepts any one account |
| `PROHIBITED_GROUPS`      | V-216530 | `root-system`, `root-lr` | task groups the account of last resort must not have |
| `IDLE_TIMEOUT_MAX`       | V-216532 | `5` | minutes, console and vty lines |
| `BUFFER_SIZE_MIN`, `ARCHIVE_SIZE_MIN` | V-216533 | `None` | organization-defined `logging buffered` bytes and `logging archive` MB; `None` only requires a size |
| `FIPS_AUTHENTICATION`, `FIPS_PRIVACY` | V-216538, V-216539 | `sha`, `aes` | accepted SNMPv3 authentication and privacy |
| `ALGORITHMS`             | V-216540 | `hmac-sha2` | accepted NTP key algorithms (`md5` fails) |
| `FIPS_CIPHERS`           | V-216542 | AES-CTR/GCM | accepted `ssh server algorithms cipher` ciphers |
| `BANNER`                 | V-216525 | start of the DoD banner | |

## Where the rules differ from the STIG check text

- Management lines: `line console`, plus for the vty lines the `line template` each `vty-pool` uses (`line
  default` when there is no `vty-pool` or it names no `line-template`).
- V-216523: passes with `access-class ingress <acl>` on the vty lines or `ssh server ipv4|ipv6 access-list <acl>`.
  Every applied ACL must be defined and no `permit` entry may have the source `any`; whether the permitted hosts
  are the management network is not checked. Management Plane Protection (`control-plane management-plane`) alone
  is not accepted.
- V-216524: IOS XR has no lockout after failed logons; as the STIG says, the rule checks that the login list of
  the console and vty lines starts with a server group (`group tacacs+`, `group radius` or an `aaa group server`)
  that has servers. Whether the servers are online is not checked.
- V-216525: `banner login` or `banner motd`; only the start of the banner is compared.
- V-216526: passes with a syslog server at severity informational (the default, or `logging trap`) or `logging
  buffered informational|debugging`.
- V-216527, V-216536: IOS XR stamps log messages with the date and time by default, so a missing `service
  timestamps` passes; `service timestamps disable` and `service timestamps log uptime|disable` fail.
- V-216528: only `log-input` counts (not `log`), on deny entries of ACLs applied to interfaces (`ipv4|ipv6
  access-group`). Skips when no interface ACL has a deny entry.
- V-216529: besides the STIG's examples, the TFTP server fails. `call-home` with `service active` (on by default
  for Smart Licensing in recent releases) fails unless `CALL_HOME_ALLOWED`.
- V-216530: fails with more than one `username`, with the account in `root-system` or `root-lr`, and when a login
  list of the console or vty lines doesn't start with a server group and fall back to `local`.
- V-216532: a missing `exec-timeout` (default 10 minutes) and `exec-timeout 0 0` fail.
- V-216533: needs `logging buffered <size>` and `logging archive` with a `device` and an `archive-size`.
- V-216534: passes when a syslog server receives severity critical: its `severity` is critical up to debugging.
- V-216537: any `clock timezone` with an offset from -12 to +14 or a named region maps to UTC and passes; log
  messages must carry the date and time.
- V-216538, V-216539: SNMPv1/v2c communities, groups and trap hosts fail. V-216539 also needs `priv` on SNMPv3
  groups and trap hosts (the STIG's check example has `auth` hosts, its fix adds `priv aes 256`). Skips when SNMP
  has no community, user, group or host.
- V-216540: the key of every `ntp server` must be a `trusted-key` and an `hmac-sha2` `authentication-key`, with
  `authenticate`. Skips when no NTP server is configured.
- V-216531, V-216541, V-216542: the STIG only checks `ssh server v2`. V-216542 also fails on `ssh server
  algorithms cipher` entries outside `FIPS_CIPHERS` (3DES, CBC).
- V-216544: the login list of the console and vty lines must start with a server group with two or more servers.

## Manual checks

V-216545 (configuration backups: `configuration commit auto-save` shows in the configuration, but backups taken
by Netpicker or another system don't), V-216546 (DoD-approved CA certificates; not applicable without PKI),
V-216549 (IOS XR release supported by Cisco).
