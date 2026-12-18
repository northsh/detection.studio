---
icon: start
title: Prologue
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

## Getting started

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
| ES\|QL, EQL, Lucene | Lucene matches `keyword` fields case-sensitively. EQL's `:` ignores case, and backend 2.3.0 wraps ES\|QL fields in `to_lower`. | [Elastic](/docs/elastic) |
| LogQL | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. | [Loki](/docs/loki) |
| SQLite | `LIKE` ignores case for ASCII letters only, so `É` and `é` differ. | [SQLite](/docs/sqlite) |

## Basics

<Cards>
<Card title="Pipelines" icon="pipeline" href="/docs/pipelines" tag="8 min">Map fields to your schema, fail on unknown ones and scope rules to hosts.</Card>
<Card title="Filters" icon="filter" href="/docs/pipelines/filters" tag="6 min">Keep exclusions for your own tools out of the rule, and check their rule IDs.</Card>
<Card title="Log sources" icon="onboard" href="/docs/sources" tag="10 min">Which path your events take, and what each hop does to them.</Card>
</Cards>

## Methodology

<Cards>
<Card title="Pyramid of Pain" icon="target" href="/docs/method" tag="10 min">One LSASS dump detected by hash, by tool and by behaviour.</Card>
<Card title="Scoring rules" icon="target" href="/docs/method/robustness" tag="6 min">Score each field by who controls it, and write the score into the rule.</Card>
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

| Area | Technique | What it catches |
| --- | --- | --- |
| Execution | [Base64 offset](/docs/deeper/encoded) | Encoded commands at any alignment, PowerShell's UTF-16 included |
|  | [Windash switches](/docs/deeper/windash) | `/urlcache` and Unicode dashes in place of `-urlcache` |
|  | [Carets and quotes](/docs/deeper/obfuscation) | `c^e^r^t^u^t^i^l` and `"cer"tutil` |
|  | [Renamed binaries](/docs/deeper/renamed) | System tools copied under another name |
|  | [Fake system processes](/docs/deeper/masquerading) | `svchost.exe` in the wrong folder or under the wrong parent |
|  | [Process lineage](/docs/deeper/lineage) | A server process that starts a shell or a recon tool |
| Persistence and lateral movement | [Run keys](/docs/deeper/run-keys) | Autostart values that launch from user-writable folders or script hosts |
|  | [Remote service creation](/docs/deeper/remote-services) | PsExec-style services installed over `ADMIN$` |
|  | [WMI remote execution](/docs/deeper/wmi-execution) | wmiexec on the target and `wmic process call create` on the source |
| Credential access | [Password spraying](/docs/deeper/spraying) | Many accounts from one source, or many guesses at one account |
|  | [Kerberoasting](/docs/deeper/kerberoasting) | RC4 service tickets for user service accounts |
|  | [DCSync](/docs/deeper/dcsync) | Directory replication by an account that is not a domain controller |
|  | [NTDS.dit extraction](/docs/deeper/ntds) | Copies of the Active Directory database |
|  | [Honey credentials](/docs/deeper/honeytokens) | Any use of a decoy account, key or file |
|  | [Secrets sweeps](/docs/deeper/secrets-sweeps) | One identity reading many credential stores |
|  | [Instance metadata](/docs/deeper/metadata-credentials) | A shell or web app pulling cloud role credentials |
| Evasion and impact | [Log tampering](/docs/deeper/log-tampering) | Cleared event logs and disabled audit policy |
|  | [Defender tampering](/docs/deeper/defender-tampering) | Disabled protection and new exclusions |
|  | [Shadow copy deletion](/docs/deeper/shadow-copies) | The recovery wipe before ransomware encrypts |
| Network and cloud | [Network egress](/docs/deeper/egress) | System tools connecting to public addresses |
|  | [DNS tunnelling](/docs/deeper/dns-tunnelling) | Data hidden in long or numerous DNS names |
|  | [Group by identity](/docs/deeper/identity-grouping) | Cloud API enumeration spread across rotating addresses |
| Agent-driven intrusions | [Machine-speed sessions](/docs/deeper/machine-speed) | Shell sessions faster than a person types |
|  | [Agent output banners](/docs/deeper/agent-banners) | Labels an LLM agent echoes around command output |
|  | [Hallucination tells](/docs/deeper/hallucinations) | Actions on accounts, paths and tables that never existed |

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
<Card title="Cloudflare WAF" icon="edge" href="/docs/edge/cloudflare">Hunt in Cloudflare logs, then deploy block, challenge and skip rules with Terraform.</Card>
</Cards>

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
