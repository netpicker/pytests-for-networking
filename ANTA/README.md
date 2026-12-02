# Arista EOS health (ANTA)

Netpicker rules for Arista EOS devices (`arista_eos`), ported from
[ANTA](https://github.com/aristanetworks/anta) v1.11.0, the Arista Network Test Automation framework
(the validation part of AVD). There is one rule for every ANTA test that runs without inputs.

The rules are plain Python and do not need the `anta` package: nothing has to be installed. Each rule declares
the same `show … | json` command that the ANTA test runs. Netpicker collects these commands over the agent's CLI
(SSH) connection when it backs up the device, so no eAPI is needed. Each rule's docstring gives the ANTA test name
and a link to its documentation.

Each rule file holds just the rule function: helpers such as `eos_output` and constants are defined inside it,
so a rule is self-contained when copied into Netpicker. flake8 enforces this (`NPR001`/`NPR002`, see
`lint/flake8_single_rule.py`).

The policy is disabled by default. While it is disabled, its commands are not collected and its rules don't run.
After enabling it, back up your Arista devices once: until then the rules are skipped with
"no output of '…' yet: back up the device first".

## Outcomes

| ANTA     | Netpicker                                                                   |
|----------|-----------------------------------------------------------------------------|
| success  | pass                                                                        |
| failure  | fail at the rule's severity, with ANTA's failure message                    |
| skipped  | skipped, with ANTA's reason (e.g. MLAG disabled, command not supported)     |
| error    | fail at the rule's severity, message starts with `ANTA error:`              |

## Defaults and severity

Where an ANTA test has optional inputs, the rule uses ANTA's defaults, as UPPER_CASE constants at the top of the
rule. Edit them, or the rule's severity, like any other Netpicker rule.

Severity on failure:

- HIGH: BGP, MLAG, power, cooling, temperature, chassis and module health
- MEDIUM: NTP, reload cause, running-config diffs, and other tests
- LOW: agent logs, coredump, ZTP, logging, LANZ, GreenT

## Not included

- Tests that need expected values (BGP peers, interfaces, VLANs, EOS version, NTP servers, VTEP addresses)
- `VerifyRoutingStatus`: without inputs it expects all routing to be disabled, so it would fail on every routed device
- `VerifyLoggingLogsGeneration`, `VerifyLoggingHostname` and `VerifyLoggingTimestamp`: they send log messages to
  the device

## License

ANTA is Copyright (c) 2023-2026 Arista Networks, Inc. and licensed under the
[Apache License 2.0](https://github.com/aristanetworks/anta/blob/main/LICENSE). The test logic and failure
messages of these rules are derived from it.
