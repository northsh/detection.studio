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
  {"_expect": true, "_note": "IIS worker", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /priv"},
  {"_expect": false, "_note": "user at a desk", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": false, "_note": "not whoami", "ParentImage": "C:\\Program Files\\Apache\\bin\\httpd.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c dir"}
]
```

The rule looks for `whoami.exe` started by a web server process, a common first command after an attacker lands a [web shell](https://attack.mitre.org/techniques/T1505/003/). Only the first test event matches. The second has Explorer as its parent, and the third comes from Apache but runs `cmd.exe` rather than whoami.

Each event is marked with whether the rule should match it, and the bar above the events shows how many behave as expected. Try adding `'\explorer.exe'` to the `ParentImage` list. The second event starts to match and turns red, because a user running whoami at their desk is exactly the noise this rule is meant to avoid.

> [!FIELD] Microsoft Security, 2021
> During the ProxyLogon attacks on Exchange, Microsoft's hunting guidance included a query for [processes started by the IIS worker process](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/), `w3wp.exe`, and another for PowerShell started by it. A web server has little reason to start a shell or a discovery tool, so this parent and child pair stays a dependable first rule.

## Start here

If you are new to Sigma, these five pages cover the ground every other page builds on. They explain how a rule is put together, how to prove that it works, and how pipelines and filters adapt it to your field names, your hosts and your noisy tools.

<Cards>
<Card title="Your first rule" icon="rule" href="/docs/first-rule" tag="5 min">A certutil download rule, explained part by part.</Card>
<Card title="Testing rules" icon="test" href="/docs/testing" tag="5 min">Catch the attack, ignore normal activity.</Card>
<Card title="Pipelines" icon="pipeline" href="/docs/pipelines" tag="8 min">Map fields to your schema and fail on misnamed ones.</Card>
<Card title="Filters" icon="filter" href="/docs/pipelines/filters" tag="6 min">One file of exclusions for every rule it names.</Card>
<Card title="Scoping to hosts" icon="target" href="/docs/pipelines/scope" tag="6 min">Only domain controllers, or only developer workstations.</Card>
</Cards>

## Why Sigma

Sigma is one more layer between you and your SIEM, so it has to earn its place. These two pages make the case: one with real converted queries, the other with the arrival of models that can write SPL and KQL for you.

<Cards>
<Card title="Why Sigma" icon="why" href="/docs/why" tag="10 min">Watch one rule's native query grow with every pipeline, filter and threshold.</Card>
<Card title="Sigma in the age of AI" icon="ai" href="/docs/why/ai" tag="12 min">Why AI-written detections should be Sigma rules you can review and test.</Card>
</Cards>

## Language quirks

A Sigma rule says what to match, but each backend decides how the comparison happens. The same condition can therefore mean different things on different platforms, and the conversion gives no warning when it does. The table lists the differences that most often turn a correct rule into a silent one, with a link to the page that explains each in detail.

| Language | Quirk | Read more |
| --- | --- | --- |
| SPL | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. | [Late events](/docs/splunk/late-events) |
| KQL | `==` is case-sensitive and `=~` is not. `has` uses the term index, while `contains` scans every value. | [Defender](/docs/defender) |
| ES\|QL, EQL, Lucene | Lucene matches `keyword` fields case-sensitively. EQL's `:` and ES\|QL's `TO_LOWER` are the usual ways around it. | [Elastic](/docs/elastic) |
| LogQL | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. | [Loki](/docs/loki) |
| SQLite | `LIKE` ignores case for ASCII letters only, so `É` and `é` differ. | [SQLite](/docs/sqlite) |

## Method

Before writing more rules, it helps to decide what each one should look for. These pages compare detecting indicators, tools and behaviour, and show how to choose observables that an attacker cannot easily change.

<Cards>
<Card title="Pyramid of Pain" icon="target" href="/docs/method" tag="10 min">One LSASS dump detected by hash, by tool and by behaviour.</Card>
<Card title="Robustness" icon="shield" href="/docs/method/robustness" tag="10 min">Score your rules and move them up the pyramid.</Card>
</Cards>

## Rule packs

Most teams start with rules someone else wrote. These pages cover choosing a SigmaHQ package, tuning it without editing upstream files, and running a rule repository as code.

> [!FIELD] SigmaHQ, 2017
> The upstream rule [Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml) was first written in 2017 and is still being extended. Its parent list now covers `nginx.exe`, `php-cgi.exe` and Tomcat's `java.exe` as well as `w3wp.exe`, which is the kind of upkeep you inherit for free when you start from a shared pack.

<Cards>
<Card title="Rule packs" icon="book" href="/docs/packs" tag="10 min">Which SigmaHQ package to start with, and how to pull it in.</Card>
<Card title="Managing detections" icon="database" href="/docs/packs/managing" tag="12 min">Status, forks, deprecations and staged rollout.</Card>
<Card title="Other rule sources" icon="shield" href="/docs/packs/sources" tag="8 min">Vet a third-party rule before you trust it.</Card>
<Card title="Community rules" icon="community" href="/docs/packs/community" tag="12 min">detections.ai, SOC Prime and vendor repositories, and how to vet what you take.</Card>
</Cards>

## Deeper topics

These pages take one problem each and follow it all the way through. They are where the docs stop explaining Sigma and start using it to solve problems that plain queries handle badly.

<Cards>
<Card title="Base64-encoded commands" icon="hunt" href="/docs/deeper/encoded" tag="10 min">Why one URL has three encodings, and how to exclude safely.</Card>
<Card title="Command-line obfuscation" icon="hunt" href="/docs/deeper/obfuscation" tag="8 min">Dash variants, carets and quotes, and when to reach for a regex.</Card>
<Card title="Renamed binaries" icon="hunt" href="/docs/deeper/renamed" tag="8 min">Match OriginalFileName, not Image, to catch a renamed rundll32.</Card>
<Card title="Process masquerading" icon="hunt" href="/docs/deeper/masquerading" tag="8 min">System process names in the wrong folder or under the wrong parent.</Card>
<Card title="Password spraying" icon="hunt" href="/docs/deeper/spraying" tag="8 min">Correlation rules that count accounts per source address.</Card>
<Card title="Network egress" icon="hunt" href="/docs/deeper/egress" tag="7 min">Use cidr to find LOLBins talking to the internet.</Card>
<Card title="Log sources" icon="onboard" href="/docs/sources" tag="8 min">The audit settings and collectors your rules depend on.</Card>
<Card title="AWS root login" icon="cloud" href="/docs/sources/aws" tag="8 min">One CloudTrail rule in four SIEMs.</Card>
<Card title="Cloudflare WAF" icon="edge" href="/docs/edge/cloudflare" tag="7 min">Hunt in Cloudflare logs, then block at the edge.</Card>
</Cards>

## SIEM guides

Once the basics are in place, most of the remaining work is specific to the platform you deploy to. Each track goes deeper into one SIEM, covering how it stores events, what its query language does well, and the habits that experienced engineers rely on when they write detections for it.

<Cards>
<Card title="Splunk" icon="splunk" href="/docs/splunk">Search habits, macros and the CIM pipelines.</Card>
<Card title="Splunk hunting and tuning" icon="tune" href="/docs/splunk/tuning">tstats over data models, risk-based alerting and where exclusions belong.</Card>
<Card title="Elastic" icon="elastic" href="/docs/elastic">ES|QL, EQL or Lucene, and how each handles case.</Card>
<Card title="Elastic hunting and tuning" icon="tune" href="/docs/elastic/tuning">Hunt with ES|QL, then fix look-back gaps, case traps and broad exceptions.</Card>
<Card title="ElastAlert or Elastic Security?" icon="elastic" href="/docs/elastic/elastalert">When to run detections in ElastAlert 2, and what Sigma generates for each.</Card>
<Card title="Microsoft Defender" icon="defender" href="/docs/defender">Hunt with KQL, then promote to a custom detection.</Card>
<Card title="Advanced hunting" icon="hunt" href="/docs/defender/hunting">InitiatingProcess columns, DeviceEvents and custom detection limits.</Card>
<Card title="Sentinel vs Defender" icon="shield" href="/docs/sentinel">Tables, retention, cost, rule types and three Kusto pipelines compared.</Card>
<Card title="Sentinel tuning" icon="tune" href="/docs/sentinel/tuning">Query frequency, ingestion delay, watchlists and automation rules.</Card>
<Card title="Grafana Loki" icon="loki" href="/docs/loki">Stream labels decide what every query costs.</Card>
<Card title="SQLite" icon="sqlite" href="/docs/sqlite">Run rules over exported logs locally.</Card>
</Cards>

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
