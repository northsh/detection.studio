---
icon: start
title: Prologue
description: An introduction to detection engineering with Sigma, for people who already run a SIEM.
---

Detection engineering means you decide what an attacker would have to do in your environment, make sure those actions reach a log, and write the searches that alert when they happen. The searches get the attention, but you'll spend most of your effort on the first two parts. Picking behaviour worth alerting on takes judgement, and finding out which events your SIEM receives means you dig through forwarders, parsers and index settings until you trust them.

The nav follows the same work. [Getting started](/docs/first-rule) writes and tests a first rule. The Basics shape events with [pipelines](/docs/pipelines) and [filter files](/docs/pipelines/filters), and [Log sources](/docs/sources) gets them in, with a hardening page per identity and cloud provider. [Methodology](/docs/method) is about choosing what to detect, and Running detections covers rule packs, their management and CI.

<CoverageExplorer />

## Sigma as the working language

Every SIEM has its own query language. If you're on Splunk you write SPL, on Microsoft Sentinel you write KQL, and if you run both you end up writing each detection twice and keeping the two copies in step by hand. [Sigma](https://sigmahq.io/docs/basics/rules.html) is a YAML format for the detection logic itself, and the pySigma converter turns each rule into the query language of whichever SIEM you run. The rule below converts in your browser into five languages, and the queries update as you type.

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

The rule looks for `whoami.exe` started by a web server, which is often the first command an attacker runs after landing a [web shell](https://attack.mitre.org/techniques/T1505/003/). Try adding `'\nginx.exe'` to the parent list and watch how each language spells the same change.

> [!FIELD] Microsoft Security, 2021
> During the ProxyLogon attacks on Exchange, Microsoft's hunting guidance included a query for [processes started by the IIS worker process](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/), `w3wp.exe`, and another for PowerShell started by it. A web server has little reason to start a shell or a discovery tool, so this parent and child pair is still one of the first rules worth deploying.

These pages treat Sigma as a tool, with no loyalty attached. [Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) run Sigma rules straight over Windows event logs during an investigation, which is handy, but Elastic, Splunk and Microsoft also publish large rule libraries in their own languages, such as [Elastic's detection-rules](https://github.com/elastic/detection-rules) and [Splunk Security Content](https://github.com/splunk/security_content). Plenty of strong teams write only SPL or KQL, and if native queries are what your team reads and reviews, you should keep writing them.

We use Sigma for the examples because one rule shows the same idea in every SIEM at once, and because its filter files and test events put the tuning work where you can see it. You can carry the techniques over to whichever language you write detections in.

Before you write a rule, write down why it exists. Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) asks for nine sections per detection, from Goal and Blind Spots and Assumptions to Validation and Response. Most of them fit inside a Sigma rule, with `description` for the goal, `tags` for the categorization, `falsepositives` for known benign causes and test events for validation. Blind spots and response steps have no field, so keep them in a markdown file next to the rule where the analyst who gets paged can find them.

<StudioCta />

## Getting started

<Cards>
<Card title="Getting started with Sigma" icon="rule" href="/docs/first-rule" tag="10 min">Write a rule for AWS root sign-ins, prove it with events, and keep false positives out with a filter.</Card>
<Card title="Sigma versus native queries" icon="why" href="/docs/why" tag="12 min">One rule's native query grows with every filter and threshold, and models write those queries now.</Card>
</Cards>

## Basics

<Cards>
<Card title="Pipelines" icon="pipeline" href="/docs/pipelines" tag="8 min">Map fields to your schema, fail on unknown ones and set per-rule search options.</Card>
<Card title="Filter files" icon="filter" href="/docs/pipelines/filters" tag="6 min">Keep exclusions for your own tools out of the rule, and check their rule IDs.</Card>
</Cards>

## Methodology

<Cards>
<Card title="The Pyramid of Pain" icon="target" href="/docs/method" tag="10 min">One LSASS dump detected by hash, by tool and by behaviour.</Card>
<Card title="Logging and technique coverage" icon="target" href="/docs/method/coverage">Map the logs you ingest to ATT&CK data components, then count the techniques your rules cover.</Card>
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

## Log sources

<Cards>
<Card title="Collecting logs" icon="onboard" href="/docs/sources" tag="10 min">Which path your events take, and what each hop does to them.</Card>
<Card title="Identity providers" icon="shield" href="/docs/sources/okta">Okta, Entra ID and Google Workspace logs, and the hardening changes to alert on.</Card>
<Card title="Cloud and code" icon="cloud" href="/docs/sources/aws">AWS and GitHub audit logs, and the guardrails attackers remove first.</Card>
</Cards>

## Digging deeper

One technique per page, each with a broken rule to fix and the filter that keeps it quiet.

<TechniqueIndex />

## Language quirks

The same Sigma condition can mean different things on different platforms, and the converter gives no warning when it does. These are the differences that most often turn a correct rule into a silent one, so read them before you trust a query you didn't test.

| Language | Quirk |
| --- | --- |
| [Splunk SPL](/docs/late-events) | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. |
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
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
