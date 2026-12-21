# Palo Alto Networks NDM STIG

Netpicker rules for the **Palo Alto Networks NDM STIG, Version 3, Release 4** (benchmark date 01 Jul 2026, DISA
package `U_PAN_Y26M07_STIG.zip`), platform `paloalto_panos`. The NDM (Network Device Management) STIG covers the
management plane: administrators, authentication, logging, alarms, NTP, SNMP and the banner.

**This is the last release: DISA sunset the Palo Alto Networks STIGs with it.** V3R4 adds V-285311 (a supported
PAN-OS version) to sunset them, and DISA no longer maintains them.

The rules read the configuration backup, which for PAN-OS is `show` in configure mode with XML output (the
candidate configuration of the firewall). It leaves out most defaults, so a missing setting means the PAN-OS
default. Settings that Panorama pushes in templates are not in it: on Panorama-managed firewalls, rules may fail on
settings that come from Panorama. The rules read `shared` and every vsys; Panorama itself is not covered.

The element paths follow Palo Alto's own STIG validation skillet (`pan-community/STIG_skillets`) and the
iron-skillet baseline configuration.

35 rules: 30 checked from the configuration, 5 manual (skipped with "manual check: …"). V-228647 checks LDAP
from the configuration and skips for a manual FIPS-CC check when RADIUS or TACACS+ is used. 4 rules are CAT I
(`high`).

## Settings to review

| Constant                 | Rules | Default | Meaning |
|--------------------------|-------|---------|---------|
| `ACCOUNT_OF_LAST_RESORT` | V-228660, V-228673, V-268323 | `None` | the emergency administrator; `None`: the one local account |
| `AUTHORIZED_SERVICES`    | V-228645 | `()` | management services the ISSO authorized, e.g. `'userid-service'`, `'http-ocsp'` |
| `IDLE_TIMEOUT_MAX`       | V-228658 | `10` | minutes; raise it only with a mission need documented by the AO |
| `THRESHOLD`, `DATABASES` | V-228661 | `75`, all six log databases | log database alarm threshold (%) |

## Where the rules differ from the STIG check text

- Local accounts (V-268323, and the account of last resort in V-228660 and V-228673) are administrators without
  an authentication profile or with a `local-database` one.
- V-228639: every administrator must lock out after at most 3 failed attempts: the lockout of its authentication
  profile, or `admin-lockout` for an account without one (the STIG checks the profile of the account of last
  resort).
- V-228645, V-228655, V-228669: a management service counts as enabled when `disable-<service>` is `no`. A missing
  setting counts as disabled, as in Palo Alto's skillet. V-228655 and V-228669 also fail on interface management
  profiles that allow Telnet or HTTP. V-228645 checks Telnet, HTTP, the User-ID services, HTTP OCSP and SNMPv3, not
  the rest of the PPSM CAL.
- V-228645, V-228670: SNMP must be version 3 unless `disable-snmp` is `yes`.
- V-228661: passes with alarm thresholds of 75% or lower.
- V-228665: needs two different NTP servers; whether they are in different geographic regions is not checked.
- V-228671, V-228672: check the log settings and log forwarding profiles (shared and per vsys), not whether the
  security rules use the profiles. V-228672 accepts SNMP trap, syslog or email.
- V-228673: passes when an authentication server profile exists and every administrator other than the account
  of last resort uses an authentication profile with RADIUS, LDAP, Kerberos, TACACS+ or SAML.

## Manual checks

V-228659 (one person in two of the Security, Crypto and Audit Administrator roles), V-228667 (PIV: DoD CA
certificates, certificate profile and OCSP), V-228674 (DoD-approved PKI device certificates), V-228676 (default
admin password), V-285311 (supported PAN-OS version). V-228647 for RADIUS and TACACS+ (FIPS-CC mode).
