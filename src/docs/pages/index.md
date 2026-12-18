---
icon: start
title: Prologue
description: Detection engineers decide which steps of an attack to look for, then write rules that find them in every SIEM they run.
---

<CoverageExplorer />

These pages work top-down. [Methodology](/docs/method) picks the steps worth detecting, and the rest show how to write each rule once and run it everywhere. Every example is a [Sigma](https://sigmahq.io/docs/basics/rules.html) rule converted live into the languages your SIEMs speak: Splunk SPL, Elastic ES|QL, Kusto KQL for Microsoft Sentinel and Defender, Grafana LogQL and SQL.

> [!TIP] Follow along in the Studio
> Every rule on these pages is editable, and the [Studio](/) converts the same way with your own rules, pipelines and filters. To run the converter on your machine instead, `uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk -p splunk_windows rule.yml` needs nothing installed beyond [uv](https://docs.astral.sh/uv/). With pipx, run `pipx install sigma-cli`, then `sigma plugin install splunk`.

```sigma live stacked tutorial targets="splunk,esql,kusto@microsoft_xdr,loki,sqlite" focus="6-12"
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

The rule looks for `whoami.exe` started by a web server, a common first command after an attacker lands a [web shell](https://attack.mitre.org/techniques/T1505/003/). Edit it and all five queries change with it.

> [!FIELD] Microsoft Security, 2021
> During the ProxyLogon attacks on Exchange, Microsoft's hunting guidance included a query for [processes started by the IIS worker process](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/), `w3wp.exe`, and another for PowerShell started by it. A web server has little reason to start a shell or a discovery tool, so this parent and child pair stays a dependable first rule.

## Getting started

<Cards>
<Card title="Getting started with Sigma" icon="rule" href="/docs/first-rule" tag="10 min">Write a rule for AWS root sign-ins, prove it with events, and keep false positives out with a filter.</Card>
<Card title="Why Sigma" icon="why" href="/docs/why" tag="12 min">One rule's native query grows with every filter and threshold, and models write those queries now.</Card>
</Cards>

## Basics

<Cards>
<Card title="Pipelines" icon="pipeline" href="/docs/pipelines" tag="8 min">Map fields to your schema, fail on unknown ones and set per-rule search options.</Card>
<Card title="Filters" icon="filter" href="/docs/pipelines/filters" tag="6 min">Keep exclusions for your own tools out of the rule, and check their rule IDs.</Card>
<Card title="Log sources" icon="onboard" href="/docs/sources" tag="10 min">Which path your events take, and what each hop does to them.</Card>
</Cards>

## Methodology

<Cards>
<Card title="The Pyramid of Pain" icon="target" href="/docs/method" tag="10 min">One LSASS dump detected by hash, by tool and by behaviour.</Card>
<Card title="Baselining to a standard" icon="target" href="/docs/method/baselines">Stack-count a behaviour, approve what you find in a filter, alert on the rest.</Card>
<Card title="Chaining weak signals" icon="target" href="/docs/method/weak-signals">Count distinct low-fidelity rules per host.</Card>
<Card title="Anomaly scoring in Python" icon="target" href="/docs/method/anomaly-scoring">Score session tempo outside the SIEM, alert on the scores with Sigma.</Card>
</Cards>

## Running detections

<Cards>
<Card title="Rule packs" icon="book" href="/docs/packs" tag="15 min">Start from a pinned SigmaHQ package and vet every rule from anywhere else.</Card>
<Card title="Managing detections" icon="database" href="/docs/packs/managing" tag="12 min">Status, forks, deprecations and staged rollout.</Card>
<Card title="Testing in CI" icon="ci" href="/docs/ci" tag="8 min">Lint, test against events, then run the queries in Elasticsearch, Loki and SQLite.</Card>
</Cards>

## Digging deeper

One technique per page, each with a broken rule to fix and the filter that keeps it quiet.

<TechniqueIndex />

## Language quirks

The same Sigma condition can mean different things on different platforms, and the conversion gives no warning when it does. These are the differences that most often turn a correct rule into a silent one.

| Language | Quirk |
| --- | --- |
| [Splunk SPL](/docs/splunk#late-events) | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. |
| [Kusto KQL](/docs/defender) | Used by Sentinel and Defender, and unrelated to Kibana's KQL. `==` is case-sensitive and `=~` is not. `has` uses the term index, while `contains` scans every value. |
| [Elastic ES\|QL, EQL, Lucene](/docs/elastic) | Lucene matches `keyword` fields case-sensitively. EQL's `:` ignores case, and backend 2.3.0 wraps ES\|QL fields in `to_lower`. |
| [Grafana LogQL](/docs/loki) | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. |
| [SQLite](/docs/sqlite) | `LIKE` ignores case for ASCII letters only, so `É` and `é` differ. |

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
<Card title="Cloudflare WAF" icon="edge" href="/docs/edge/cloudflare">Hunt in Cloudflare logs, then deploy block, challenge and log rules with Terraform.</Card>
</Cards>

## References

- [Sigma documentation: rules](https://sigmahq.io/docs/basics/rules.html)
- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
