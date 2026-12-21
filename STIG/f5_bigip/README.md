# F5 BIG-IP TMOS NDM STIG

Netpicker rules for the **F5 BIG-IP TMOS NDM STIG, Version 1, Release 3** (benchmark date 30 Sep 2026, DISA
package `U_F5_BIG-IP_TMOS_Y26M10_STIG.zip`), platforms `f5_linux`, `f5_ltm` and `f5_tmsh`. The NDM (Network Device
Management, the BIG-IP "Device Management") STIG covers the management plane: accounts, authentication, password
policy, logging, NTP, idle timeouts and the banners.

The TMOS STIGs replace the older F5 BIG-IP STIG package (`U_F5_BIG-IP_Y25M01_STIG.zip`, Device Management V2R4). The
TMOS package also holds the ALG V1R4, Firewall (AFM) V1R2, DNS V1R2 and VPN V1R2 STIGs, not covered here.

The rules read the configuration backup, which for BIG-IP is tmsh `show running-config recursive` (`f5_linux`) or
`cd /` + `list recursive` (`f5_ltm`, `f5_tmsh`): the same tmsh format, from the root folder (`ltm virtual
Common/vs_app`). It leaves out defaults, so a missing setting means the BIG-IP default (for example no `sys ntp
timezone` is America/Los_Angeles, no `auth source` is local authentication, no `max-login-failures` is 0: no lockout).
Each rule parses the `{ }` blocks; quoted strings (banner texts, the ntp and syslog `include`) may span lines, and a
shell prompt line before the configuration is ignored. Objects are matched without their folder (`Common/`).

The backup has no `sys db` variables: `show running-config` leaves them out (Netpicker's `f5_ltm` spec reads them in
a separate `sys-db` readout). The rules that need one (V-266078, V-266092, and `log.ssl.level` in V-266068) check it
when the backup has `sys db` entries, and otherwise skip as a manual check (V-266068 then checks the rest).

29 rules: 22 checked from the configuration, 7 manual (skipped with "manual check: …"). V-266067 fails on a
privileged default role for remote users and otherwise skips as a manual check. 8 rules are CAT I (`high`).

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `SESSION_LIMIT_MAX`      | V-266064 | `10` | organization-defined maximum of Configuration Utility connections |
| `ACCOUNT_OF_LAST_RESORT` | V-266066 | `None` | the one local account allowed; `None` accepts any one account |
| `ALLOWED_DEFAULT_ROLES`  | V-266067 | `('no-access',)` | role of remote users without a remote role group |
| `MAX_ATTEMPTS`, `LOCKOUT_MIN` | V-266069 | `3`, `900` | failed logins, lockout seconds |
| `PROHIBITED_PORTS`       | V-266084 | ftp, telnet, tftp, finger, exec, login | virtual server ports that fail; add what the PPSM CAL prohibits |
| `MFA_SOURCES`            | V-266085 | `cert-ldap`, `radius`, `tacacs` | accepted `auth source` types |
| `IDLE_TIMEOUT_MAX`       | V-266095 | `300` | seconds; raise it only for a documented and validated mission requirement |
| `BANNER`, `SHORT_BANNER` | V-266070, V-266134 | start of the DoD banner, the short SSH banner | |

## Where the rules differ from the STIG check text

- Defaults: a missing setting is the BIG-IP default: `sys httpd max-clients` 10 (V-266064), `auth-pam-idle-timeout`
  1200, `auth-pam-dashboard-timeout` off, `console-inactivity-timeout` and `sys sshd inactivity-timeout` 0, `cli
  global-settings idle-timeout` disabled (V-266095), `auth-pam-validate-ip` on (V-266135), `mcpd audit` disabled,
  `tmm` log levels informational and `mcpd log-level` notice (V-266068), `sys sshd banner` disabled (V-266134).
- Password policy (V-266087 to V-266091): `policy-enforcement` is taken as enabled when it is missing (the default
  since BIG-IP 14.0); an explicit `policy-enforcement disabled` fails.
- V-266066: fails with more than one `auth user`. The account's role is not checked.
- V-266067: fails when remote authentication is used and `auth remote-user default-role` is not in
  `ALLOWED_DEFAULT_ROLES`; whether the remote role groups (or local users) have the appropriate role is a manual check.
- V-266068: log levels pass at the STIG level or more verbose (debug); `mcpd audit` passes as enabled, verbose or
  debug.
- V-266069: a `lockout-duration` of 0 (or missing: locked until an administrator unlocks the account) passes, as does
  900 seconds or more.
- V-266070, V-266134: only the start of the DoD banner is compared. SSH also accepts the short banner.
- V-266075: needs two different remote syslog hosts, in `remote-servers` or as `udp(...)` / `tcp(...)` destinations
  in the syslog `include`. Whether they are central and separate from the appliance is not checked.
- V-266077: UTC aliases (Etc/UTC, GMT, Zulu, ...) pass.
- V-266078: in a backup with `sys db` entries, a missing `liveinstall.checksig` fails.
- V-266079: RADIUS needs two `auth radius-server` entries with different addresses in `auth radius system-auth`;
  TACACS+ needs two servers and `authentication use-all-servers`; LDAP, Active Directory and ClientCert LDAP need two
  servers. Local authentication fails. Whether the servers are online is not checked.
- V-266084: the STIG check is the PPSM CAL; the rule only fails enabled virtual servers on `PROHIBITED_PORTS` and
  skips when there are no virtual servers.
- V-266085: `auth source type` must be ClientCert LDAP, RADIUS or TACACS+. Whether the server enforces MFA is not
  checked.
- V-266086: every NTP server must be a `server <address> key <n>` line in the `sys ntp include` with a `trustedkey`
  for that key; servers in the `sys ntp servers` list (no key) fail. /etc/ntp/keys is not checked. Skips without NTP
  servers.

## Manual checks

V-266065 (shared/group accounts of members who left), V-266074 (log storage per the System Security Plan), V-266080
(BIG-IP release supported by F5), V-266083 (device certificate from a DoD-approved CA), V-266096 (configuration
backups: Netpicker backups and UCS archives don't show in the configuration). V-266093 (OCSP response max age) and
V-266094 (DoD-approved OCSP responder) are not applicable without ClientCert LDAP and manual with it. V-266078 and
V-266092 when the backup has no `sys db`.
