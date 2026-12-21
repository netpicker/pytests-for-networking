# Arista MLS EOS 4.X NDM STIG

Netpicker rules for the **Arista MLS EOS 4.X NDM STIG, Version 2, Release 2** (benchmark date 02 Apr 2025, DISA
package `U_Arista_MLS_EOS_4-X_Y25M07_STIG.zip`), platform `arista_eos`. The NDM (Network Device Management) STIG
covers the management plane: accounts, AAA, logging, NTP, SNMP, SSH and the banner.

The rules read the configuration backup, which for EOS is `show running-config`. It leaves out defaults, so a
missing command means the EOS default (for example `management telnet` and `management api http-commands` are shut
down, `logging buffered` is at debugging and `logging trap` at informational, SSH has no idle timeout). Each rule
parses the configuration by indentation (`management ssh`, `management security`, `aaa group server`, ...); `!`
comments are ignored and a `banner login` is read up to its `EOF` line.

21 rules: 17 checked from the configuration, 4 manual (skipped with "manual check: …"). 8 rules are CAT I (`high`).

The same DISA package holds the Arista MLS EOS 4.X Router V2R2 and L2S (layer 2 switch) V2R3 STIGs, not covered
here.

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `SESSION_LIMIT_MAX`      | V-255947 | `None` | organization-defined `management ssh` connection limit; `None` only requires one |
| `MAX_ATTEMPTS`, `LOCKOUT_SECONDS` | V-255949 | `3`, `900` | lockout policy |
| `BANNER`, `SHORT_BANNER` | V-255950 | start of the DoD banner, the short DoD banner | |
| `PROHIBITED`             | V-255952 | `management telnet`, `management api http-commands` | services that fail with `no shutdown` |
| `ACCOUNT_OF_LAST_RESORT` | V-255953 | `None` | the one local account allowed; `None` accepts any one account other than `admin` |
| `MIN_LENGTH`             | V-255954 | `15` | password minimum length |
| `IDLE_TIMEOUT_MAX`       | V-255956 | `10` | minutes, console and SSH |
| `ALGORITHMS`             | V-255958 | `sha1`, `sha256`, `sha384`, `sha512` | accepted NTP key algorithms (`md5` fails) |
| `FIPS_AUTHENTICATION`    | V-255959 | `sha`, `sha224` … `sha512` | accepted SNMPv3 authentication |
| `FIPS_MACS`, `FIPS_CIPHERS` | V-255960, V-255961 | SHA-2 MACs, AES-CTR/GCM ciphers | accepted SSH algorithms |
| `MIN_LEVEL`              | V-255962 | `5` (notifications) | lowest accepted `logging buffered` / `logging trap` severity |

## Where the rules differ from the STIG check text

- V-255947: needs an explicit `connection limit` under `management ssh` (the EOS default of 50 is not shown).
- V-255948: passes with an inbound `ip access-group` (or `ipv6 access-group`) under `management ssh`. Every applied
  ACL must be defined and no `permit` entry may have the source `any`; whether the permitted hosts are the
  management network is not checked.
- V-255949: `failure` at most 3 and `duration` at least 900 seconds on `aaa authentication policy lockout`.
- V-255950: only `banner login` counts (shown before login); a DoD banner in `banner motd` alone fails.
- V-255951: needs `aaa authentication policy on-success log` and `on-failure log`, and exec, system and
  `commands all` accounting (start-stop or stop-only) to `logging` or a server group. The STIG example sends it to
  RADIUS; any method passes.
- V-255952: telnet and the HTTPS command API (eAPI) fail when enabled with `no shutdown`, in any VRF. Other
  services are not checked.
- V-255953: fails with more than one `username`, a `username admin`, or when `aaa authentication login default`
  doesn't use a server group with servers (the local account is then not a last resort). The account's role and
  the sealed-envelope step are not checked.
- V-255955: needs `entropy source hardware` or `haveged` under `management security` and `fips restrictions` under
  `management ssh`. That the SSH host key was regenerated afterwards can't be seen.
- V-255956: a missing `idle-timeout` (or 0) under `management console` or `management ssh` fails.
- V-255958: two or more `ntp server` lines with a `key`; each key defined with an accepted algorithm and trusted,
  and `ntp authenticate` (or `ntp authenticate servers`). The STIG only shows sha1; MD5 keys fail (`ALGORITHMS`).
  The time zone in the fix text is not checked.
- V-255959: SNMPv1/v2c (communities, v1/v2c groups, users and hosts), v3 groups or hosts with `noauth`, and v3
  users without SHA authentication fail. Skips when SNMP is not configured.
- V-255960, V-255961: a missing `mac` / `cipher` line under `management ssh` fails (the EOS defaults include
  hmac-sha1 and AES-CBC). The STIG's example cipher `aes512-ctr` does not exist and is not accepted.
- V-255962: the EOS defaults pass; `logging buffered` / `logging trap` above notifications (warnings … emergencies)
  fail, as do `no logging on`, `no logging buffered`, `no logging trap` and `logging trap disabled`.
- V-255963: `aaa authentication login default` must name a server group with servers (an `aaa group server` with
  `server` lines, or the built-in `radius` / `tacacs+` / `ldap` with server hosts). `local` may follow it as the
  last resort. Console login and whether the servers are online are not checked.
- V-255966: passes with a `logging host` or `logging vrf <vrf> host`.

## Manual checks

V-255957 (organization-defined role-based access policy; not applicable without role-based access), V-255964
(configuration backups: Netpicker backups don't show in the configuration), V-255965 (DoD-approved CA
certificates; not applicable without PKI), V-255967 (EOS release supported by Arista).
