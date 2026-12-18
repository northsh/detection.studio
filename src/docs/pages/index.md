---
icon: start
title: Detection engineering, by example
description: How SPL, KQL, ES|QL, LogQL and SQL really behave, with the quirks and habits that decide whether a detection fires.
---

Many detection teams work in more than one SIEM. Endpoint data may live in one platform, cloud and application logs in another, and the same detection idea has to be written in each of their query languages. Those languages look alike at first, but they disagree about case, about time windows and about how much data a filter has to read, so a rule that works on one platform can stay silent on the next. These pages are for the engineers who write those rules. Each example puts a Sigma rule next to the queries it becomes, so you can compare how each language expresses the same logic, and when you edit the rule the queries and the test results change with it.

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
  {"_expect": true, "_note": "IIS worker", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /priv"},
  {"_expect": false, "_note": "user at a desk", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": false, "_note": "not whoami", "ParentImage": "C:\\Program Files\\Apache\\bin\\httpd.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c dir"}
]
```

The rule looks for `whoami.exe` started by a web server process. Only the first test event matches: the second has Explorer as its parent, and the third comes from Apache but runs `cmd.exe` rather than whoami. Each event is marked with whether the rule should match it, and the bar above the events shows how many behave as expected. Try adding `'\explorer.exe'` to the `ParentImage` list. The second event starts to match and turns red, because a user running whoami at their desk is exactly the noise this rule is meant to avoid.

## Start here

If you are new to Sigma, these five pages cover the ground every other page builds on. They explain how a rule is put together, how to prove that it works, and how pipelines and filters adapt it to your field names, your hosts and your noisy tools.

<Cards>
<Card title="Your first rule" icon="rule" href="/docs/first-rule" tag="5 min">A walk through each part of a real rule and what it does.</Card>
<Card title="Test before you ship" icon="test" href="/docs/testing" tag="5 min">Check that a rule matches the attack and ignores normal activity.</Card>
<Card title="Pipelines" icon="pipeline" href="/docs/pipelines" tag="8 min">Map fields to your schema and fail the build on misnamed ones.</Card>
<Card title="One exclusion, many rules" icon="filter" href="/docs/pipelines/filters" tag="6 min">Keep environment exclusions in one filter file that tunes every rule it names.</Card>
<Card title="Scope a rule to some hosts" icon="target" href="/docs/pipelines/scope" tag="6 min">Run a rule only on domain controllers or developer workstations.</Card>
</Cards>

## Quirks worth knowing

A Sigma rule says what to match, but each backend decides how the comparison actually happens. The same condition can therefore mean different things on different platforms, and the conversion gives no warning when it does. The table lists the differences that most often turn a correct rule into a silent one, with a link to the page that explains each in detail.

| Language | Quirk | Read more |
| --- | --- | --- |
| SPL | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. | [Late events](/docs/splunk/late-events) |
| KQL | `==` is case-sensitive and `=~` is not. `has` uses the term index, while `contains` scans every value. | [Defender](/docs/defender) |
| ES\|QL, EQL, Lucene | Lucene matches `keyword` fields case-sensitively. EQL's `:` and ES\|QL's `TO_LOWER` are the usual ways around it. | [Elastic](/docs/elastic) |
| LogQL | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. | [Loki](/docs/loki) |
| SQLite | `LIKE` ignores case for ASCII letters only, so `É` and `é` differ. | [SQLite](/docs/sqlite) |

## Go further

These pages take one problem each and follow it all the way through. They are where the docs stop explaining Sigma and start using it to solve problems that plain queries handle badly.

<Cards>
<Card title="Find payloads hidden in Base64" icon="hunt" href="/docs/deeper/encoded" tag="10 min">Why one URL has three encodings, and how to exclude a health check without opening a hole.</Card>
<Card title="Get the logs in first" icon="onboard" href="/docs/sources" tag="8 min">The audit settings and collectors that decide which fields your rules can see.</Card>
<Card title="AWS root login, everywhere" icon="cloud" href="/docs/sources/aws" tag="8 min">One CloudTrail rule converted for four SIEMs, then pushed as far as each one goes.</Card>
<Card title="Block ARTEX agents at the edge" icon="edge" href="/docs/edge/cloudflare" tag="7 min">Hunt in Cloudflare logs and turn the same rule into a WAF expression.</Card>
</Cards>

## Pick your SIEM

Once the basics are in place, most of the remaining work is specific to the platform you deploy to. Each track goes deeper into one SIEM, covering how it stores events, what its query language does well, and the habits that experienced engineers rely on when they write detections for it.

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
