---
icon: start
title: Detection engineering, by example
description: How SPL, KQL, ES|QL, LogQL and SQL behave, and the quirks that stop rules from firing.
---

Many detection teams work in more than one SIEM. Endpoint data may live in one platform and cloud and application logs in another, so the same detection idea has to be written in several query languages. Those languages look alike, but they disagree about case, about time windows and about how much data a filter has to read. A rule that works on one platform can stay silent on the next.

These pages are for the engineers who write those rules. Each example puts a [Sigma](https://github.com/SigmaHQ/sigma-specification) rule next to the queries it becomes, so you can compare how each language expresses the same logic. When you edit the rule, the queries and the test results change with it.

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
  {"_expect": true, "_note": "An attacker's web shell makes the IIS worker run whoami /priv", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /priv"},
  {"_expect": false, "_note": "A user at their desk runs whoami", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": false, "_note": "An Apache web server runs cmd to list a folder", "ParentImage": "C:\\Program Files\\Apache\\bin\\httpd.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c dir"}
]
```

The rule looks for `whoami.exe` started by a web server process, a common first command after an attacker lands a [web shell](https://attack.mitre.org/techniques/T1505/003/). Only the first test event matches. The second has Explorer as its parent, and the third comes from Apache but runs `cmd.exe` rather than whoami.

Each event carries a verdict: **Caught** and **Ignored** are correct, **Missed** and **False positive** are not. Click a row to see the whole event, with the fields the rule reads in bold. Try adding `'\explorer.exe'` to the `ParentImage` list. The second event becomes a false positive, because a user running whoami at their desk is exactly the noise this rule is meant to avoid.

> [!FIELD] Microsoft Security, 2021
> During the ProxyLogon attacks on Exchange, Microsoft's hunting guidance included a query for [processes started by the IIS worker process](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/), `w3wp.exe`, and another for PowerShell started by it. A web server has little reason to start a shell or a discovery tool, so this parent and child pair stays a dependable first rule.

## Start here

<Cards>
<Card title="Your first rule" icon="rule" href="/docs/first-rule" tag="10 min">Write a rule, prove it with events, and move its exclusion into a filter.</Card>
<Card title="Why Sigma" icon="why" href="/docs/why" tag="12 min">One rule's native query grows with every filter and threshold, and models write those queries now.</Card>
</Cards>

## Language quirks

A Sigma rule says what to match, but each backend decides how the comparison happens. The same condition can therefore mean different things on different platforms, and the conversion gives no warning when it does. The table lists the differences that most often turn a correct rule into a silent one, with a link to the page that explains each in detail.

| Language | Quirk | Read more |
| --- | --- | --- |
| SPL | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. | [Late events](/docs/splunk#late-events) |
| KQL | `==` is case-sensitive and `=~` is not. `has` uses the term index, while `contains` scans every value. | [Defender](/docs/defender) |
| ES\|QL, EQL, Lucene | Lucene matches `keyword` fields case-sensitively. EQL's `:` and ES\|QL's `TO_LOWER` are the usual ways around it. | [Elastic](/docs/elastic) |
| LogQL | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. | [Loki](/docs/loki) |
| SQLite | `LIKE` ignores case for ASCII letters only, so `É` and `é` differ. | [SQLite](/docs/sqlite) |

## Your environment

<Cards>
<Card title="Pipelines and filters" icon="pipeline" href="/docs/pipelines" tag="12 min">Map fields, fail on unknown ones, keep exclusions in filter files and scope rules to hosts.</Card>
<Card title="Log sources" icon="onboard" href="/docs/sources" tag="10 min">Which path your events take, and what each hop does to them.</Card>
</Cards>

## Writing robust rules

<Cards>
<Card title="Pyramid of Pain" icon="target" href="/docs/method" tag="12 min">One LSASS dump detected by hash, by tool and by behaviour, and how to score a rule.</Card>
<Card title="Hidden command lines" icon="hunt" href="/docs/deeper/encoded" tag="12 min">Base64, dash variants, carets and quotes.</Card>
<Card title="Binaries that lie" icon="hunt" href="/docs/deeper/renamed" tag="10 min">Renamed tools by PE metadata, fake system processes by folder and parent.</Card>
<Card title="Password spraying" icon="hunt" href="/docs/deeper/spraying" tag="10 min">Correlation rules that count accounts per source.</Card>
<Card title="Network egress" icon="hunt" href="/docs/deeper/egress" tag="8 min">Use cidr to find system tools talking to the internet.</Card>
</Cards>

## Running detections

<Cards>
<Card title="Rule packs" icon="book" href="/docs/packs" tag="15 min">Start from a pinned SigmaHQ package and vet every rule from anywhere else.</Card>
<Card title="Managing detections" icon="database" href="/docs/packs/managing" tag="12 min">Status, forks, deprecations and staged rollout.</Card>
<Card title="Testing in CI" icon="ci" href="/docs/ci" tag="8 min">Lint, test against events, then run the queries in Elasticsearch, Loki and SQLite.</Card>
</Cards>

## SIEM guides

<Cards>
<Card title="Splunk" icon="splunk" href="/docs/splunk">Pipelines, Windows field names and late events.</Card>
<Card title="Splunk hunting and tuning" icon="tune" href="/docs/splunk/tuning">tstats over data models, risk-based alerting and where exclusions belong.</Card>
<Card title="Elastic" icon="elastic" href="/docs/elastic">ES|QL, EQL or Lucene, ECS, and ElastAlert or Elastic Security.</Card>
<Card title="Elastic hunting and tuning" icon="tune" href="/docs/elastic/tuning">Hunt with ES|QL, then fix look-back gaps and broad exceptions.</Card>
<Card title="Microsoft Defender" icon="defender" href="/docs/defender">Advanced hunting columns, then custom detections.</Card>
<Card title="Microsoft Sentinel" icon="shield" href="/docs/sentinel">The right Kusto pipeline, then schedule, tune and suppress.</Card>
<Card title="Grafana Loki" icon="loki" href="/docs/loki">Stream labels decide what every query costs.</Card>
<Card title="SQLite" icon="sqlite" href="/docs/sqlite">Run rules over exported logs locally.</Card>
<Card title="Cloudflare WAF" icon="edge" href="/docs/edge/cloudflare">Hunt in Cloudflare logs, then block at the edge.</Card>
</Cards>

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
