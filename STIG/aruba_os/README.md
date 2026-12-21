# HPE Aruba Networking AOS NDM STIG

Netpicker rules for the **HPE Aruba Networking AOS NDM STIG, Version 1, Release 2** (benchmark date 30 Sep 2026,
DISA package `U_HPE_Aruba_Networking_AOS_Y26M10_STIG.zip`), platform `aruba_os`. The STIG covers ArubaOS 8
Mobility Conductors and controllers (gateways); DISA has no STIG for AOS-CX or AOS-S switches. The NDM (Network
Device Management) STIG covers the management plane: management users, admin authentication, password policy,
logging, NTP, SNMP, the control plane firewall and the banner.

The rules read the configuration backup, `show running-config`. It leaves out defaults, so a missing command
means the ArubaOS default (for example no `loginsession timeout` is 15 minutes, no `authport` on an LDAP server is
389, no `default-role` under `aaa authentication mgmt` is `root`). Each rule parses the configuration by
indentation (`aaa password-policy mgmt`, `aaa server-group`, `web-server profile`, `ip access-list session`, ...);
`!` closes a block, double quotes are removed and a `banner motd` is read up to its closing delimiter.

Many STIG checks use the web UI (Configuration >> System >> Admin); the rules check the configuration commands
behind those settings.

37 rules: 34 checked from the configuration, 3 manual (skipped with "manual check: …"). 9 rules are CAT I (`high`).

The same DISA package holds the HPE Aruba Networking AOS Wireless V1R3 and VPN V1R2 STIGs, not covered here.

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `MAX_SESSIONS`           | V-266903 | `3` | `max-concurrent-sessions` per local `mgmt-user` |
| `MAX_ATTEMPTS`, `LOCKOUT_MINUTES` | V-266911 | `3`, `15` | `password-lock-out` and `password-lock-out-time` |
| `DEFAULT_ROLE`           | V-266909, V-266948 | `root` | `aaa authentication mgmt` default role (the STIG's value) |
| `DENIED_PORTS`           | V-266928 | `17`, `8080`, `8081`, `8082`, `8088` | TCP ports `firewall cp` must deny for IPv4 and IPv6 |
| `KEY_ATTRIBUTE`          | V-266929 | `userPrincipalName` | LDAP key attribute for certificate (CAC) login |
| `IDLE_MINUTES`, `IDLE_SECONDS` | V-266941 | `5`, `300` | CLI `loginsession timeout`, web UI `session-timeout` |
| `TRAPS`                  | V-266952 | `wlsxProcessDied`, `wlsxProcessRestart` | process traps that must not be disabled |
| `TIMEZONES`              | V-266954 | `None` | organization-defined zone names; `None` accepts any |
| `SAFEGUARDS`, `REQUIRED` | V-266961 | attack rates, spoofing protection; `()` | DoS safeguards; `REQUIRED` lists the organization's must-haves |
| `LOGGING_LEVELS`         | V-266968 | `{}` | organization-defined level per logging category; `{}` only requires one level |
| `ACCOUNT_OF_LAST_RESORT` | V-266975 | `admin` | the one local account allowed |
| `ALGORITHMS`             | V-266976 | `('sha1',)` | NTP key algorithms (ArubaOS offers MD5 and SHA1) |
| `BANNER`                 | V-266912 | start of the DoW banner | |

## Where the rules differ from the STIG check text

- Admin authentication rules (V-266909, -929, -930, -948, -970) follow `aaa authentication mgmt` `server-group` to
  its `aaa server-group` and its `auth-server` entries; the `Internal` database is not an authentication server.
- V-266903, V-266975: `mgmt-user webui-cacert` and `mgmt-user ssh-pubkey` lines map certificates and keys, they are
  not local accounts. V-266903 checks every local account, not only `admin`; a missing `max-concurrent-sessions`
  fails.
- V-266908: the security category at level debugging, as `logging level debugging security` or the STIG's
  `logging security level debug`; a level for a subcategory only (`subcat`) does not count.
- V-266910: checks the session ACLs applied (`ip access-group <acl> session`) to `gigabitethernet` and
  `port-channel` ports that are not shut down; fails when none is applied. Each ACL's last IPv4 entry must be `any
  any any deny log` and its last IPv6 entry `ipv6 any any any deny log`.
- Password policy rules (V-266911, -931 … -935, -967): `aaa password-policy mgmt` must also be enabled (`enable`),
  since the policy is off by default. Values above the STIG's (longer lockout, more characters) pass.
- V-266928: checks the STIG's example ports in `firewall cp` (also as a port range) and that OSPF (`router ospf`,
  `ip ospf`) is not configured. Whether other services are needed is not checked.
- V-266929: client certificate login is `web-server profile` `mgmt-auth certificate` (the "Client certificate"
  option in the web UI); every admin authentication server must be LDAP with `key-attribute userPrincipalName`.
  The STIG text joins the two with "and"; the rule requires both. Whether the trusted CAs are DoW CAs is not
  checked.
- V-266930: every admin authentication server must be LDAP with `authport 636` and `preferred-conn-type ldap-s`
  (the default when not shown). RADIUS and TACACS servers fail.
- V-266937: every LDAP server (not only the admin ones) needs `authport 636`, and every SNMP user `priv-prot AES`.
  Skips without LDAP servers and SNMP users.
- V-266938: every trusted CA (`crypto-local pki TrustedCA`) needs a `crypto-local pki rcp` whose first
  `revocation-check` method is OCSP with an `ocsp-url`, or CRL with a `crl-location` (the STIG title allows CRLs).
  Skips without trusted CAs (no PKI).
- V-266941: missing `loginsession timeout` (15 minutes) or web `session-timeout` (900 seconds) fails, as does a
  CLI timeout of 0. Lower values pass.
- V-266952: needs `snmp-server host`, `snmp-server enable trap`, and neither process trap disabled.
- V-266954: ArubaOS keeps UTC by default; no `clock timezone`, an IANA zone name or a zone with a valid offset
  passes.
- V-266958: SNMPv1/v2c communities fail as well (they can't use an HMAC). Skips without SNMP users and communities.
- V-266961: passes with any DoS safeguard in the global `firewall` settings (`attack-rate`,
  `prohibit-ip-spoofing`, ...); set `REQUIRED` for the organization's list.
- V-266976: needs `ntp authenticate`, and every `ntp server` must use a `key` that is a `ntp trusted-key` and
  defined as SHA1. Skips without NTP servers.

## Manual checks

V-266971 and V-266972 (configuration backups and the site backup policy: Netpicker backups don't show in the
configuration), V-266973 (certificates from an approved service provider; not applicable without PKI).
