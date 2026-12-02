<img src="https://netpicker.io/wp-content/uploads/2024/01/netpicker-logo-276x300.png" width="160">

# Pytests for networking

Ready-made compliance, security and health rules for network devices, shipped with
[Netpicker](https://netpicker.io).

Netpicker discovers your devices, backs up their configurations and runs automated tests against them. The rules
in this repository come with every Netpicker installation, so you can check your network against CIS hardening
benchmarks, known vulnerabilities (CVEs) and vendor health checks without writing any code. Each rule is a short,
readable Python test, so you can see exactly what it checks, adjust it, or use it as a starting point for your own.

## What's included

Each folder appears in Netpicker as a policy. The policies are disabled by default: enable the ones you need in
Netpicker.

| Policy | Folder | What it checks |
|---|---|---|
| **CIS** | [`CIS`](CIS) | CIS benchmark hardening for Cisco IOS, Cisco WLC, Fortinet and Juniper Junos: passwords, AAA, SNMP, NTP, logging, banners, routing protocol authentication and more |
| **CVEasy examples** | [`CVEasy_examples`](CVEasy_examples) | 2025 vulnerability checks for Arista, Aruba, Cisco (IOS, IOS XE, IOS XR, NX-OS), Fortinet, Juniper and Palo Alto: flags devices that run an affected software version with the vulnerable feature configured |
| **Arista EOS health (ANTA)** | [`ANTA`](ANTA) | Health checks for Arista EOS ported from Arista's [ANTA](https://github.com/aristanetworks/anta) framework: BGP, MLAG, hardware, interfaces, VXLAN, system and more. See the [ANTA README](ANTA/README.md) |
| **Integrations** | [`Integrations`](Integrations) | Examples that check devices against your source of truth in NetBox, Infrahub or Slurpit |
| **Extended examples** | [`examples_extended`](examples_extended) | More advanced examples, such as SNMP trap hosts and BGP prefix consistency across an HA pair |

## How a rule looks

A rule is a Python function that receives the device's configuration (and, where needed, command output) and
asserts what should be true. When an assertion fails, Netpicker reports the rule as failed at its severity.

```python
from comfy.compliance import medium


@medium(
    name='rule_ssh_version_2',
    platform=['cisco_ios'],
)
def rule_ssh_version_2(configuration):
    """SSH version 2 is enabled."""
    assert 'ip ssh version 2' in configuration, 'SSH version 2 is not enabled'
```

## Write your own rules

You can edit any shipped rule or add your own in Netpicker's rule editor. The [rule examples](EXAMPLES.md) show
how to:

- match single and multiple configuration lines
- run show commands and parse their output, including with TextFSM
- target groups of devices with tags
- use data from NetBox in a rule

## Contributing

Ideas, fixes and new rules are welcome: open an issue or a pull request.

Rules are tested with YAML test cases under [`tests`](tests), which give a rule sample configuration or command
output and the expected outcome. To run them, use the Netpicker rule-test container:

```bash
docker run --rm -v "$PWD":/w -w /w netpicker/crt test-rules -n auto -p runner.yaml_rules --rootdir /w /w
```

Code style is checked with flake8 (`flake8 $(git ls-files '*.py')`).

## Learn more

- [netpicker.io](https://netpicker.io): product information
- [Rule examples](EXAMPLES.md)
- Questions: [support@netpicker.io](mailto:support@netpicker.io)
