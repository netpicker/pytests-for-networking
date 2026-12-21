# Cisco IOS-XE Router NDM and Switch NDM STIGs

Netpicker rules for two DISA STIGs, platform `cisco_xe` (the rules also run on `cisco_ios`):

| Module       | STIG | Rules | Automated |
|--------------|------|-------|-----------|
| `ndm_router` | **Cisco IOS XE Router NDM STIG, Version 3, Release 7** (benchmark date 01 Apr 2026, DISA package `U_Cisco_IOS-XE_Router_Y26M04_STIG.zip`) | 42 | 39 |
| `ndm_switch` | **Cisco IOS XE Switch NDM STIG, Version 3, Release 6** (benchmark date 01 Apr 2026, DISA package `U_Cisco_IOS-XE_Switch_Y26M04_STIG.zip`) | 42 | 39 |

The NDM (Network Device Management) STIGs cover the management plane: accounts, AAA, logging, NTP, SNMP, SSH,
password policy and the banner. Both STIGs have the same 42 requirements (STIG IDs `CISC-ND-*`) under different
V-IDs; they differ in CISC-ND-000010, -000460 and -000620 (see below). Each STIG has 3 manual rules (skipped with
"manual check: …") and 8 CAT I (`high`) rules.

The rules read the configuration backup, which for IOS-XE is `show running-config`. It leaves out defaults, so a
missing command means the IOS-XE default (no `exec-timeout` is 10 minutes, no `logging trap` is informational, no
`file privilege` is 15, no `ip http timeout-policy` is 180 seconds idle). Each rule parses the configuration by
indentation (`line vty`, `archive`, `aaa common-criteria policy`, `ip access-list`, ...); `!` comments are ignored
and a `banner login` is read up to its closing delimiter (`^C` or another character).

The same DISA packages hold the IOS-XE Router RTR and Switch L2S/RTR STIGs, not covered here.

## Settings to review

| Constant                 | Rules (STIG ID) | Default | Meaning |
|--------------------------|-----------------|---------|---------|
| `SESSION_LIMIT_MAX`      | CISC-ND-000010 | `None` | organization-defined session limit; `None` only requires one |
| `MAX_ATTEMPTS`, `BLOCK_FOR_MIN` | CISC-ND-000150 | `3`, `900` | `login block-for` attempts and seconds |
| `BANNER`                 | CISC-ND-000160 | start of the DoD banner | |
| `PROHIBITED`             | CISC-ND-000470 | the STIG's list | commands that fail when present |
| `CALL_HOME_FOR_SMART_LICENSING` | CISC-ND-000470 | `False` | `True` allows `service call-home` on older devices that need it for Smart Licensing |
| `ACCOUNT_OF_LAST_RESORT` | CISC-ND-000490 | `None` | the one local account allowed; `None` accepts any one account |
| `MINIMUM`                | CISC-ND-000550 … -000610 | 15, 1, 1, 1, 1, 8 | password policy minimums |
| `IDLE_TIMEOUT_MAX`       | CISC-ND-000720 | `5` | minutes, console, vty and HTTP |
| `LOGGING_BUFFER_MIN`     | CISC-ND-000980 | `None` | organization-defined buffer size in bytes; `None` only requires a size |
| `MIN_LEVEL`              | CISC-ND-001000 | `critical` | least severe `logging trap` level allowed as the cut-off |
| `FIPS_AUTHENTICATION`, `FIPS_PRIVACY` | CISC-ND-001130, -001140 | `sha`, `sha-2`; `aes` | SNMP user algorithms |
| `ALGORITHMS`             | CISC-ND-001150 | `hmac-sha2-256`, `cmac-aes-128` | NTP key algorithms; add `md5` for releases without SHA-2 |
| `FIPS_MACS`, `FIPS_CIPHERS` | CISC-ND-001200, -001210 | SHA-2 MACs, AES-CTR/GCM | accepted SSH algorithms |
| `MIN_SERVERS`            | CISC-ND-001370 | `2` | authentication servers |

## Where the rules differ from the STIG check text

- CISC-ND-000010: passes with a `session-limit` on `line vty` (the switch STIG's example) or vty ranges switched off
  with `transport input none` (the router STIG's example). When the HTTP(S) server is on, `ip http max-connections`
  is required.
- Account and privilege auditing (CISC-ND-000090, -000100, -000110, -000120, -000330, -000880, -001250, -001270):
  pass with `archive` > `log config` > `logging enable`. CISC-ND-000210 also needs `logging userinfo`.
- CISC-ND-000140: every vty range that accepts connections needs an inbound `access-class`; the ACL must be defined
  and may not permit the source `any`. Whether the permitted hosts are the management network is not checked.
- CISC-ND-000290: only ACLs applied to interfaces (`ip access-group`, `ipv6 traffic-filter`) are checked; standard
  ACLs pass with `log` (they have no `log-input`). Skips when those ACLs have no deny entry.
- CISC-ND-000380, -000390 (and -000460 on the switch): not applicable without `logging persistent`. The router STIG's
  CISC-ND-000460 checks `file privilege` always.
- CISC-ND-000470: also fails on Telnet on a vty (`transport input telnet` or `all`), which the STIG's list leaves out.
  Commands in the list fail only when they are in the configuration; defaults of older releases that don't show
  (for example `ip bootp server`) are not detected.
- CISC-ND-000490: fails with more than one `username`, when the account has no `common-criteria-policy` (the STIG's
  note) and when no `aaa authentication login` list tries a server group before `local`. The account's privilege
  level is not checked.
- CISC-ND-000550 … -000610: check the `aaa common-criteria policy` named by the local account
  (`common-criteria-policy`), or every policy when no account names one.
- CISC-ND-000620: the router STIG needs `service password-encryption`; the switch STIG also needs an `enable secret`
  and fails on `enable password`.
- CISC-ND-000720: vty ranges with `transport input none` are left out; `line aux` is not checked.
- CISC-ND-001130, -001140: IOS-XE does not show `snmp-server user` in the running-config, so the SNMP user algorithms
  (`show snmp user`) are checked only when such lines are in the backup. Communities and v1/v2c groups and hosts
  fail; v3 groups and hosts must be `auth`/`priv` (-001130) or `priv` (-001140). -001140 also fails on SNMPv3 trap
  hosts with `auth`, which the STIG example shows. Skip when SNMP is not configured.
- CISC-ND-001150: every `ntp server` must use a trusted key with an algorithm in `ALGORITHMS`; MD5 fails by default.
  Skips without NTP servers.
- CISC-ND-001200, -001210: need `ip ssh version 2` and an explicit `ip ssh server algorithm mac|encryption` list.
- CISC-ND-001370: the login list of the console and every vty range (and of the HTTP server, when on) must start
  with a server group of two or more servers. Since V3R7/V3R6 the STIG example has the console use the server group
  too, with `local` as fallback.
- CISC-ND-001440: not applicable without CA trustpoints (the self-signed and Cisco licensing trustpoints are left
  out); otherwise a manual check that the CA is DoD-approved.

## Manual checks

CISC-ND-001410 (configuration backups: Netpicker backups don't show in the configuration), CISC-ND-001440 (DoD-approved
CA, see above), CISC-ND-001470 (IOS-XE release supported by Cisco).
