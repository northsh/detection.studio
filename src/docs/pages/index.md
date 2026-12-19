---
icon: start
title: Prologue
description: Detection engineering in 2027, the changes that reached the people who write rules, and the opinions these docs are built on.
---

Detection engineering means you decide what an attacker would have to do in your environment, make sure those actions reach a log, and write the searches that alert when they happen. The searches get the attention, but you'll spend most of your effort on the first two parts. Picking behaviour worth alerting on takes judgement, and finding out which events your SIEM receives means you dig through forwarders, parsers and index settings until you trust them.

<CoverageExplorer />

That job description held for a decade. By 2027 three things around it have changed: who runs the intrusion, who writes the query, and how much log data reaches anyone.

## Agents on the other side

Intrusion reports now include large language model agents holding the shell. An agent runs its reconnaissance in bursts a few seconds apart, wraps command output in labelled banners so it can parse them, and acts on guesses, such as a logon for an account that doesn't exist. A human operator rarely leaves those traces, so each one makes a rule. The [agent-driven intrusions](/docs/deeper/machine-speed) pages cover the tempo, the [banners](/docs/deeper/agent-banners) and the [hallucinated names](/docs/deeper/hallucinations).

Speed changes the response more than the detection. When the burst is over before an analyst opens the alert, the rule's output has to decide where the alert goes and what happens first. [Risk scoring and routing](/docs/method/scoring) covers that decision.

## Models writing the queries

On your side, models now draft the first version of most rules, from a threat report or a line in a ticket. They write valid SPL and KQL in seconds, and they also invent field names, so a query can run without an error and match nothing. Your time moves from typing queries to reviewing them. Review needs a rule a person can read in one pass and test events that prove it fires, and [Sigma versus native queries](/docs/why#model-written-rules) shows a model-written rule that converts without an error and stays silent.

## More logs than anyone reads

Ingest grows faster than SIEM budgets, so many teams keep alerting data in the SIEM and send the rest to object storage they query with SQL. [SQL data lakes](/docs/datalake) converts the same rules for Athena, Databricks and ClickHouse. More hops also mean more ways for a rule to go quiet. A parser change, a forwarder that stops sending or [events that arrive late](/docs/late-events) leave a rule silent with no error, and on a dashboard a silent rule looks like a quiet network.

## Unchanged since 2013

The [Pyramid of Pain](/docs/method) still decides how long a rule lives. A rule on a hash or a tool name breaks when the attacker recompiles. A rule on behaviour survives new tools, but it needs baselining before it's quiet enough to page anyone. Agents and models speed up both sides, and the behaviours worth alerting on are still credential dumping, new services, scheduled tasks and sign-ins from countries a user has no history in.

## Opinions in these docs

- Logs come before rules. Measure coverage, parsing and ingest lag, and write a recovery playbook for each, before you add rule number 26. [Detection engineering in 2027](/docs/method/start) gives the order.
- Every rule ships with events it must match and events it must ignore, and a [CI job](/docs/ci) runs both on every pull request, whether a person or a model wrote the rule.
- Put exclusions for your own tools in [filter files](/docs/pipelines/filters), and keep the rule itself the same in every estate.
- Report log coverage, false positive rates and response times. An ATT&CK coverage percentage counts tags, and [coverage](/docs/method/coverage) shows what to count instead.
- The examples use Sigma because one rule shows the same idea in every SIEM at once. If your team reads and reviews native SPL or KQL, keep writing it, as every technique here carries over.

<Cards>
<Card title="Introduction" icon="rule" href="/docs/introduction" tag="5 min">Convert one rule for five SIEMs, set up sigma-cli and pick a reading order.</Card>
<Card title="Detection engineering in 2027" icon="target" href="/docs/method/start">Get logs, lag and coverage right first, then automate, tier thousands of rules and triage threat intel.</Card>
</Cards>

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
