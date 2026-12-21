# Fortinet FortiGate Firewall NDM STIG

Netpicker rules for the **Fortinet FortiGate Firewall NDM STIG, Version 1, Release 6** (benchmark date
30 Sep 2026, DISA package `U_FN_FortiGate_Firewall_Y26M10_STIG.zip`), platform `fortinet`. The NDM (Network
Device Management) STIG covers the management plane: administrators, authentication, logging, NTP, banners and
crypto.

The rules read the configuration backup, which for FortiGate is `show full-configuration`, so defaults are in it.
When a setting is missing the rule assumes the FortiOS default. On VDOM devices the rules check the global
settings and every VDOM.

60 rules: 49 checked from the configuration, 11 manual (skipped with "manual check: …"). 9 rules are CAT I (`high`).

## Settings to review

| Constant            | Rules | Default | Meaning |
|---------------------|-------|---------|---------|
| `AUTHORIZED_ADMINS` | V-234166, -185, -186, -187, -188, -189, -190, -191, -197, -216 | `('admin',)` | administrators the ISSM authorized for that access |
| `ACCOUNT_OF_LAST_RESORT` | V-234165, V-234192 | `'admin'` | the one local administrator allowed |
| `ADMIN_LOGIN_MAX`   | V-234219 | `None` | organization-defined maximum of admin sessions; `None` doesn't check it |

## Where the rules differ from the STIG check text

- Access profiles (V-234166 and others): the STIG asks the reviewer which administrators are authorized; the
  rules use `AUTHORIZED_ADMINS`. A profile missing from the backup counts as full access, and so does `super_admin`.
- V-234168: passes with a threshold of 3 or fewer and a lockout of 900 seconds or more.
- V-234202: checks `set authentication enable` and a `key-id` on each NTP server, instead of `diagnose sys ntp status`.
- V-234210, V-234215: check `config system fips-cc` instead of `get system status`.
- V-234211, V-234212: no interface may allow HTTP or Telnet, and one must allow both HTTPS and SSH (the STIG
  looks at the management interface only).
- V-234213, V-234214: pass with an `admintimeout` of 10 minutes or less.
- V-234217: passes with an enabled IPv4 or IPv6 DoS policy; whether its thresholds fit the organization is manual.
- V-234221: accepts `set change-8-characters enable` or `set min-change-characters` of 8 or more.

## Manual checks

V-234180 (log storage size), V-234182 (automation stitch alerts), V-234184 (UTC time stamps), V-234193 (FortiOS
life cycle), V-234194 (local list of audited events), V-234195 and V-234196 (configuration backups), V-234198
(DoW-approved CAs), V-234199 (PPSM CAL review), V-234209 (default admin password), V-234220 (update validation).
