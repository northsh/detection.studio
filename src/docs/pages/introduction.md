---
icon: rule
title: Introduction
description: Convert one Sigma rule for five SIEMs, set up sigma-cli, and pick a reading order through these docs.
---

Every example in these docs is a Sigma rule that converts in your browser as you edit it, with the same pySigma backends you'd run in CI. You don't need anything installed to read along. To ship the rules to your own SIEM you need [uv](https://docs.astral.sh/uv/) for sigma-cli, or the Studio.

> [!TIP] Do this
> 1. Edit the rule below and watch five query languages change with it.
> 2. Run `uvx --from sigma-cli sigma check rules/` on your first rule, then convert it with your SIEM's backend.
> 3. Read [Getting started with Sigma](/docs/first-rule), then [Pipelines](/docs/pipelines) and [Filter files](/docs/pipelines/filters), then your SIEM's guide.

## One rule, five languages

Every SIEM has its own query language. If you're on Splunk you write SPL, on Microsoft Sentinel you write KQL, and if you run both you end up writing each detection twice and keeping the two copies in step by hand. [Sigma](https://sigmahq.io/docs/basics/rules.html) is a YAML format for the detection logic itself, and the pySigma converter turns each rule into the query language of whichever SIEM you run.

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

These pages treat Sigma as a tool, with no loyalty attached. [Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) run Sigma rules straight over EVTX files during an investigation. Elastic, Splunk and Microsoft publish large rule libraries in their own languages, such as [Elastic's detection-rules](https://github.com/elastic/detection-rules) and [Splunk Security Content](https://github.com/splunk/security_content).

## sigma-cli on your machine

sigma-cli runs from [uv](https://docs.astral.sh/uv/) with no install step. Name the backend for your SIEM with `--with`, and pin its version so the query in review is the query you deploy.

```bash
# Is every rule valid?
uvx --from sigma-cli sigma check rules/

# Splunk, with the Windows field names
uvx --from sigma-cli --with pysigma-backend-splunk==3.2.0 \
  sigma convert -t splunk -p splunk_windows rules/

# Microsoft Defender advanced hunting
uvx --from sigma-cli --with pysigma-backend-kusto==1.0.1 \
  sigma convert -t kusto -p microsoft_xdr rules/
```

Run one backend per command. The Splunk 3.2.0 and Kusto 1.0.1 backends need different major versions of pySigma, so uv refuses to install them together. `sigma list pipelines splunk` shows the built-in pipelines for a backend, and [Pipelines](/docs/pipelines) covers when to write your own.

Keep the rules in Git from the first one. A repository with `rules/`, `filters/`, `pipelines/` and a folder of test events is all [Testing in CI](/docs/ci) needs, and that page has a working example to copy.

## A reason for each rule

Before you write a rule, write down why it exists. Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) asks for nine sections per detection, from Goal and Blind Spots and Assumptions to Validation and Response. Most of them fit inside a Sigma rule, with `description` for the goal, `tags` for the categorization, `falsepositives` for known benign causes and test events for validation. Blind spots and response steps have no field, so keep them in a markdown file next to the rule where the analyst who gets paged can find them.

<StudioCta />

## Reading order

1. [Getting started with Sigma](/docs/first-rule): a rule for AWS root sign-ins, its test events and a filter.
2. [Pipelines](/docs/pipelines) and [Filter files](/docs/pipelines/filters): map fields to your schema, and keep exclusions out of rules.
3. Your SIEM's guide, listed at the end of this page.
4. [Detection engineering in 2027](/docs/method/start), before you plan the first 90 days of a programme.
5. [Rule packs](/docs/packs) and [Testing in CI](/docs/ci), before you import anything from SigmaHQ.
6. A technique from Digging deeper whenever an incident or a threat report asks for one.

## Basics

<Cards>
<Card title="Sigma versus native queries" icon="why" href="/docs/why" tag="12 min">One rule's native query grows with every filter and threshold, and models write those queries now.</Card>
<Card title="Pipelines" icon="pipeline" href="/docs/pipelines" tag="8 min">Map fields to your schema, fail on unknown ones and set per-rule search options.</Card>
<Card title="Filter files" icon="filter" href="/docs/pipelines/filters" tag="6 min">Keep exclusions for your own tools out of the rule, and check their rule IDs.</Card>
</Cards>

## Methodology

<Cards>
<Card title="Detection engineering in 2027" icon="target" href="/docs/method/start">Get logs, lag and coverage right first, then automate, tier thousands of rules and triage threat intel.</Card>
<Card title="The Pyramid of Pain" icon="target" href="/docs/method" tag="10 min">One LSASS dump detected by hash, by tool and by behaviour, then baselined until it's quiet.</Card>
<Card title="Logging and technique coverage" icon="target" href="/docs/method/coverage">Map the logs you ingest to ATT&CK data components, then count the techniques your rules cover.</Card>
<Card title="Risk scoring and routing" icon="target" href="/docs/method/scoring">Score each alert, route it to a page, ticket or risk bucket, and chain weak signals.</Card>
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

## Advanced

<Cards>
<Card title="Advanced techniques" icon="test" href="/docs/advanced">Nation-state and infrastructure tradecraft, each with a lab plan for recording real telemetry.</Card>
</Cards>

## Language quirks

The same Sigma condition can mean different things on different platforms, and the converter gives no warning when it does. These are the differences that most often turn a correct rule into a silent one, so read them before you trust a query you didn't test.

| Language | Quirk |
| --- | --- |
| [Splunk SPL](/docs/late-events) | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. |
| [Kusto KQL](/docs/defender) | Used by Sentinel and Defender, and unrelated to Kibana's KQL. `==` is case-sensitive and `=~` is not. `has` uses the term index, while `contains` scans every value. The Sigma backend writes `=~` and `contains`, so converted rules ignore case. |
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
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
