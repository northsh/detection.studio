---
icon: start
title: Detection engineering, by example
description: Write each detection once in Sigma and convert it for the SIEM you run. Every example on these pages converts and runs in your browser.
---

You can edit the rule below. The converted query and the test results update as you type.

```sigma live targets="splunk,esql,kusto@microsoft_xdr,loki,sqlite"
title: Whoami spawned by a web server
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\httpd.exe'
      - '\tomcat9.exe'
    Image|endswith: '\whoami.exe'
  condition: selection
level: high
```
```json events
[
  {"ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /priv"},
  {"ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
  {"ParentImage": "C:\\Program Files\\Apache\\bin\\httpd.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c dir"}
]
```

Try adding `'\explorer.exe'` to the `ParentImage` list. The second test event will then match.

## Start here

<Cards>
<Card title="Your first rule" icon="rule" href="/docs/first-rule" tag="5 min">A walk through each part of a real rule and what it does.</Card>
<Card title="Test before you ship" icon="test" href="/docs/testing" tag="5 min">Check that a rule matches the attack and ignores normal activity.</Card>
</Cards>

## Pick your SIEM

Each SIEM runs the same Sigma rule differently. Each track explains what can go wrong on that platform and how to fix it.

<Cards>
<Card title="Splunk" icon="splunk" href="/docs/splunk">How scheduled searches miss late events, and how to scope queries.</Card>
<Card title="Elastic" icon="elastic" href="/docs/elastic">When to use ES|QL, EQL or Lucene, and how each handles case.</Card>
<Card title="Grafana Loki" icon="loki" href="/docs/loki">Why stream labels decide the cost of every query.</Card>
<Card title="SQLite" icon="sqlite" href="/docs/sqlite">Run rules over exported logs on your own machine.</Card>
<Card title="Microsoft Defender" icon="defender" href="/docs/defender">Hunting with KQL, and turning a query into a custom detection.</Card>
</Cards>

## How the examples work

- Rules are [Sigma](https://sigmahq.io/docs/basics/rules.html). Queries come from [pySigma](https://github.com/SigmaHQ/pySigma), the converter SigmaHQ maintains, running in your browser with [Pyodide](https://pyodide.org/).
- Test events are matched by [rsigma](https://crates.io/crates/rsigma-eval), a Rust Sigma engine compiled to WebAssembly. Your rules and events never leave your browser.
- **Studio** opens any example as a new workspace, with the same target selected.

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
