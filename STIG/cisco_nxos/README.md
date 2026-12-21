# Cisco NX-OS Switch NDM STIG

Netpicker rules for the **Cisco NX OS Switch NDM STIG, Version 3, Release 6** (benchmark date 05 Jan 2026, DISA
package `U_Cisco_NX-OS_Switch_Y26M07_STIG.zip`), platform `cisco_nxos`. The NDM (Network Device Management) STIG
covers the management plane: accounts, AAA, logging, NTP, SNMP, SSH, CoPP and the banner.

The rules read the configuration backup, which for NX-OS is `show running-config`. It leaves out defaults, so a
missing command means the NX-OS default (for example no `ssh login-attempts` is 3 attempts, no `password
strength-check` line means the check is on, no `clock timezone` is UTC). Each rule parses the configuration by
indentation (`line vty`, `interface mgmt0`, `aaa group server`, `policy-map`, ...); `!` comments are ignored and a
`banner motd` is read up to its closing delimiter.

42 rules: 39 checked from the configuration, 3 manual (skipped with "manual check: …"). 7 rules are CAT I (`high`).

The same DISA package holds the Cisco NX-OS Switch RTR (router) V3R4 and L2S (layer 2 switch) V3R4 STIGs, not
covered here.

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `SESSION_LIMIT_MAX`      | V-220474 | `None` | organization-defined `line vty` session limit; `None` only requires one |
| `PROHIBITED`             | V-220486 | `telnet`, `dhcp`, `wccp`, `nxapi`, `imp` | features that fail when enabled (the STIG's example); remove the ones operations need, never `telnet` |
| `ACCOUNT_OF_LAST_RESORT` | V-220487 | `None` | the one local account allowed; `None` accepts any one account |
| `IDLE_TIMEOUT_MAX`       | V-220493 | `5` | minutes, console and vty |
| `LOGFILE_SIZE_MIN`       | V-220496 | `None` | organization-defined logfile size in bytes; `None` only requires a size |
| `FIPS_AUTHENTICATION`    | V-220500 | `sha`, `sha-224` … `sha-512` | accepted SNMPv3 authentication |
| `ALGORITHMS`             | V-220502 | `('md5',)` | NTP key algorithms; NX-OS only has MD5 (see below) |
| `FIPS_MACS`, `FIPS_CIPHERS` | V-220488, -503, -504 | SHA-2 MACs, AES-CTR/GCM ciphers | accepted SSH algorithms |
| `BANNER`, `MAX_ATTEMPTS` | V-220481, V-220480 | start of the DoD banner, `3` | |

## Where the rules differ from the STIG check text

- AAA accounting rules (V-220475, -476, -477, -478, -482, -485, -494, -495, -506, -507, -509): pass when `aaa
  accounting default` names a server group with servers (an `aaa group server` with `server` lines, or the built-in
  `radius` / `tacacs+` with server hosts). Whether the servers are online is not checked.
- V-220479: passes with an inbound ACL on `line vty` (`access-class`) or `interface mgmt0` (`ip access-group`, the
  NX-OS v8+ example). Every applied ACL must be defined and no `permit` entry may have the source `any`; whether
  the permitted hosts are the management network is not checked.
- V-220480: `ssh login-attempts` defaults to 3, so a missing line passes.
- V-220484: ACLs used by control-plane class maps (CoPP) are left out; skips when no other ACL has a deny entry.
- V-220487: fails with more than one `username`, when login doesn't use an AAA server group (the local account is
  then not a last resort), and on `no aaa authentication login default fallback error local`. The account's role
  is not checked.
- V-220493: a missing `exec-timeout` (or 0) fails; NX-OS then has no idle timeout.
- V-220499: NX-OS keeps UTC by default; any `clock timezone` with a valid offset maps to UTC and passes.
- V-220500, V-220501: SNMPv1/v2c communities and trap hosts fail. So does the `admin` SNMP user NX-OS creates with
  MD5 authentication (and DES privacy) for the local admin account. Skips when SNMP has no community, user or host.
- V-220502: NX-OS only offers MD5 for NTP authentication. The STIG calls that a permanent finding that MD5 only
  partly mitigates; the rule passes MD5 keys (`ALGORITHMS`), like the Juniper rules. Set `ALGORITHMS = ()` to make
  it fail. Skips when no NTP server is configured.
- V-220503, V-220488: a missing `ssh macs` fails (the NX-OS default list includes hmac-sha1).
- V-220504: a missing `ssh ciphers` fails, as does `ssh cipher-mode weak`.
- V-220508: needs `logging level authpriv` 6 or higher and a `logging logfile` at severity 6 or higher.
- V-220513: `aaa authentication login default` and `console` must each use server groups with two or more servers.
- V-260464: passes when `control-plane` applies a `policy-map type control-plane` that polices, or a `copp profile`
  is set. Whether the policy fits the organization's safeguards is not checked.

## Manual checks

V-220514 (configuration backups: Netpicker backups don't show in the configuration), V-220515 (DoD-approved CA
certificates; not applicable without PKI), V-220517 (NX-OS release supported by Cisco).
