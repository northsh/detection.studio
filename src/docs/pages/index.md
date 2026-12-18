---
icon: start
title: Detection engineering, by example
description: How SPL, KQL, ES|QL, LogQL and SQL really behave, with the quirks and habits that decide whether a detection fires.
---

These pages are for detection engineers who write rules for more than one platform. Each example is a Sigma rule next to the query it becomes, so you can see what each language does with the same logic. Edit the rule and the query and test results update as you type.

```sigma live targets="splunk,esql,kusto@microsoft_xdr,loki,sqlite" focus="6-12"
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
<Card title="Pipelines" icon="pipeline" href="/docs/pipelines" tag="8 min">Map fields to your schema and fail the build on misnamed ones.</Card>
<Card title="Scope a rule to some hosts" icon="target" href="/docs/pipelines/scope" tag="6 min">Run a rule only on domain controllers or developer workstations.</Card>
</Cards>

## Quirks worth knowing

The same condition can mean different things on different platforms. These are the differences that most often turn a correct rule into a silent one.

| Language | Quirk | Read more |
| --- | --- | --- |
| SPL | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. | [Late events](/docs/splunk/late-events) |
| KQL | `==` is case-sensitive and `=~` is not. `has` uses the term index, while `contains` scans every value. | [Defender](/docs/defender) |
| ES\|QL, EQL, Lucene | Lucene matches `keyword` fields case-sensitively. EQL's `:` and ES\|QL's `TO_LOWER` are the usual ways around it. | [Elastic](/docs/elastic) |
| LogQL | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. | [Loki](/docs/loki) |
| SQLite | `LIKE` ignores case for ASCII letters only, so `É` and `é` differ. | [SQLite](/docs/sqlite) |

## Pick your SIEM

Each track goes deeper into one platform: how it stores events, what its query language is good at, and the habits experienced engineers rely on.

<Cards>
<Card title="Splunk" icon="splunk" href="/docs/splunk">How scheduled searches miss late events, and how to scope queries.</Card>
<Card title="Elastic" icon="elastic" href="/docs/elastic">When to use ES|QL, EQL or Lucene, and how each handles case.</Card>
<Card title="Grafana Loki" icon="loki" href="/docs/loki">Why stream labels decide the cost of every query.</Card>
<Card title="SQLite" icon="sqlite" href="/docs/sqlite">Run rules over exported logs on your own machine.</Card>
<Card title="Microsoft Defender" icon="defender" href="/docs/defender">Hunting with KQL, and turning a query into a custom detection.</Card>
</Cards>

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
