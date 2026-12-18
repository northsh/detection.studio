---
title: Detection engineering, by example
description: Write a rule once in Sigma. Ship it to the SIEM you run. Every rule on these pages converts live in your browser.
---

Edit the rule. The query and the test events update as you type.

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

Try it: add `'\explorer.exe'` to `ParentImage`. The second event turns green.

## Start here

<Cards>
<Card title="Your first rule" href="/docs/first-rule" tag="5 min">One rule, taken apart line by line.</Card>
<Card title="Test before you ship" href="/docs/testing" tag="5 min">Prove a rule fires, and prove it stays quiet.</Card>
</Cards>

## Pick your SIEM

Same Sigma, very different engines. Each track says what breaks and how to fix it.

<Cards>
<Card title="Splunk" href="/docs/splunk">Searches run on _time. Late events slip through.</Card>
<Card title="Elastic" href="/docs/elastic">Three query languages. Pick by job, not habit.</Card>
<Card title="Grafana Loki" href="/docs/loki">Labels are indexed. Log lines are not.</Card>
<Card title="SQLite" href="/docs/sqlite">Hunt in files you already have. Mind the case.</Card>
<Card title="Microsoft Defender" href="/docs/defender">Built for hunting. Detections need three columns.</Card>
</Cards>

## How the examples work

- Rules are [Sigma](https://sigmahq.io/docs/basics/rules.html). Queries come from [pySigma](https://github.com/SigmaHQ/pySigma), the converter SigmaHQ maintains, running in your browser with [Pyodide](https://pyodide.org/).
- Test events are matched by [rsigma](https://crates.io/crates/rsigma-eval), a Rust Sigma engine compiled to WebAssembly. Nothing leaves the page.
- **Studio** opens any example as a new workspace, with the same target selected.

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
