# Cisco ASA NDM STIG

Netpicker rules for the **Cisco ASA NDM STIG, Version 2, Release 5** (benchmark date 01 Jul 2026, DISA package
`U_Cisco_ASA_Y26M07_STIG.zip`), platform `cisco_asa`. The NDM (Network Device Management) STIG covers the
management plane: accounts, AAA, logging, NTP, SNMP, SSH, password policy, threat detection and the banner.

The rules read the configuration backup, which for the ASA is `show running-config`. It leaves out most defaults,
so a missing command means the ASA default (for example no `ssh timeout` is 5 minutes, no `http server
idle-timeout` is 20 minutes, no `ssh cipher encryption` is `medium`). Secrets show as `*****`. Each rule parses the
configuration by indentation (`aaa-server ... host`, `crypto ca trustpoint`, ...); `!` comments and the `:` header
lines are ignored.

47 rules: 44 checked from the configuration, 3 manual (skipped with "manual check: …"). 7 rules are CAT I (`high`).

The same DISA package holds the Cisco ASA Firewall V2R1, VPN V2R2 and IPS V2R1 STIGs, not covered here.

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `SESSION_LIMIT_MAX`      | V-239896 | `None` | organization-defined `quota management-session`; `None` only requires one |
| `LEVEL_MIN`              | logging rules, V-239923 | `6` (informational), `2` (critical) | lowest severity that must be logged |
| `ASDM_ALLOWED`           | V-239911 | `True` | `http server enable` (ASDM over HTTPS) passes; `False` makes it fail |
| `ACCOUNT_OF_LAST_RESORT` | V-239912 | `None` | the one local account allowed; `None` accepts any one account |
| `CIPHER_LEVELS`, `FIPS_KEX` | V-239913, -930, -931 | `fips`; DH group 14, ECDH NIST groups | accepted SSH ciphers and key exchange |
| `MIN_LENGTH` … `MIN_CHANGES` | V-239914 … V-239919 | `15`, `1`, `1`, `1`, `1`, `8` | `password-policy` minimums |
| `IDLE_TIMEOUT_MAX`       | V-239920 | `5` | minutes, console, SSH and ASDM |
| `FLASH_ALLOCATION_MIN`   | V-239922 | `None` | organization-defined KB; `None` only requires an allocation |
| `SERVERS_MIN`            | V-239924, -940, -943 | `2` | NTP, AAA and syslog servers |
| `FIPS_AUTHENTICATION`, `FIPS_PRIVACY` | V-239927, V-239928 | `sha` … `sha384`; `aes` | accepted SNMPv3 algorithms |
| `ALGORITHMS`             | V-239929 | `sha256`, `sha512`, `cmac` | NTP key algorithms; MD5 and SHA-1 fail |
| `BANNER`                 | V-239902 | start of the DoD banner | |

## Where the rules differ from the STIG check text

- Logging rules (V-239897 … -900, -903 … -905, -907 … -910, -921, -933 … -936, -938): the STIG shows `logging
  enable` and `logging buffered informational`. The rules need `logging enable` and either `logging buffered` or
  `logging trap` at informational or higher; a defined logging list also passes (its messages are not checked).
  V-239937 also needs `logging timestamp`.
- V-239901: passes when `ssh` or `http` (ASDM) access lines name the allowed hosts or networks and no `ssh`,
  `http` or `telnet` line allows any address (`0.0.0.0 0.0.0.0`, `::/0`). Whether the networks are the management
  network is not checked.
- V-239911: fails on Telnet access lines and `ssh version 1`. `http server enable` passes unless `ASDM_ALLOWED` is
  `False`; other services are not checked.
- V-239912: fails with more than one `username`, and when `aaa authentication ssh console` or `serial console` does
  not use a server group with `LOCAL` as fallback. The account's privilege level is not checked.
- V-239913, V-239930, V-239931: a missing `ssh key-exchange group` fails, as does a missing `ssh cipher encryption`
  (default `medium`). dh-group14-sha256 and the ECDH NIST groups pass besides the STIG's dh-group14-sha1. V-239930
  also fails `ssh cipher integrity low` or `all` (HMAC-MD5); its SNMP example is checked by V-239927.
- V-239920: a missing or 0 `console timeout` fails (no timeout). The `http server idle-timeout` is only checked
  with `http server enable`.
- V-239922: needs `logging flash-maximum-allocation` and `logging flash-minimum-free` (the STIG fix text);
  `logging flash-bufferwrap` is not required.
- V-239923: needs a `logging host` and `logging trap` at critical or a lower severity (or a logging list).
- V-239924, V-239929: on Firepower hardware the ASA's NTP settings are in FXOS, not in the configuration. V-239924
  then fails and V-239929 skips; check FXOS by hand.
- V-239927, V-239928: SNMPv1/v2c communities and hosts without `version 3` fail; skips when SNMP is not used.
- V-239932: in multi-context mode with a separate IDPS the STIG is not applicable; the rule still requires
  `threat-detection basic-threat`, so disable it there.
- V-239940: `aaa authentication ssh console` and `serial console` must each use a server group with two or more
  `aaa-server ... host` servers. Whether the servers are online is not checked.

## Manual checks

V-239941 (configuration backups: Netpicker backups don't show in the configuration), V-239942 (DoD-approved CA
certificates; not applicable without a `crypto ca trustpoint` other than Cisco's `_SmartCallHome_ServerCA`),
V-239944 (ASA release supported by Cisco).
