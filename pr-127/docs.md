# Prologue

> Detection engineering in 2027, the changes that reached the people who write rules, and the opinions these docs are built on.

Source: https://detection.studio/docs

<!-- The user's own words: keep them as written. -->
<!-- vale off -->

Most teams today have more detections than ever, more data than ever, and an AI reading every alert. And yet, ask which attacks they can prove they'd catch, and the room goes quiet. That's not a tooling problem. It's that the habits that kept detections honest got lost along the way.

This book doesn't care what platform you run. Managed, hybrid, or a lake you built yourself on weekends, the problems are the same. Data arrives late, fields change, rules go silent, and nothing tells you.

We start with first principles, the handful of ideas every detection rests on. Then a hundred techniques attackers are using right now, each with how to prevent it, how to detect it, and test data to prove your rule actually fires.

None of this is anti AI. Let it triage, let it summarise, let it write your first draft. But someone still has to own the question of whether your detections work. This book is for that person. Maybe that's you.

<!-- vale on -->

## The job

Detection engineering means you decide what an attacker would have to do in your environment, make sure those actions reach a log, and write the searches that alert when they happen. The searches get the attention, but you'll spend most of your effort on the first two parts. Picking behaviour worth alerting on takes judgement, and finding out which events your SIEM receives means you dig through forwarders, parsers and index settings until you trust them.

<CoverageExplorer />

A technique is covered only where all three overlap: attackers use it, a log you collect records it, and a rule you run matches that log. Each circle can shrink without raising an error, and [Three circles of coverage](https://detection.studio/docs/principles) lets you watch it happen.

That job description held for a decade. By 2027 three things around it have changed: who runs the intrusion, who writes the query, and how much log data reaches anyone.

## Agents on the other side

Intrusion reports now include large language model agents holding the shell. An agent runs its reconnaissance in bursts a few seconds apart, wraps command output in labelled banners so it can parse them, and acts on guesses, such as a logon for an account that doesn't exist. A human operator rarely leaves those traces, so each one makes a rule. The [agent-driven intrusions](https://detection.studio/docs/deeper/machine-speed) pages cover the tempo, the [banners](https://detection.studio/docs/deeper/agent-banners) and the [hallucinated names](https://detection.studio/docs/deeper/hallucinations).

Speed changes the response more than the detection. When the burst is over before an analyst opens the alert, the rule's output has to decide where the alert goes and what happens first. [Risk scoring and routing](https://detection.studio/docs/operating-model/scoring) covers that decision.

## Models writing the queries

On your side, models now draft the first version of most rules, from a threat report or a line in a ticket. They write valid SPL and KQL in seconds, and they also invent field names, so a query can run without an error and match nothing. Your time moves from typing queries to reviewing them. Review needs a rule a person can read in one pass and test events that prove it fires, and [Sigma versus native queries](https://detection.studio/docs/why#model-written-rules) shows a model-written rule that converts without an error and stays silent.

## More logs than anyone reads

Ingest grows faster than SIEM budgets, so many teams keep alerting data in the SIEM and send the rest to object storage they query with SQL. [SQL data lakes](https://detection.studio/docs/datalake) converts the same rules for Athena, Databricks and ClickHouse. More hops also mean more ways for a rule to go quiet. A parser change, a forwarder that stops sending or [events that arrive late](https://detection.studio/docs/late-events) leave a rule silent with no error, and on a dashboard a silent rule looks like a quiet network.

## Unchanged since 2013

The [Pyramid of Pain](https://detection.studio/docs/principles/behaviour) still decides how long a rule lives. A rule on a hash or a tool name breaks when the attacker recompiles. A rule on behaviour survives new tools, but it needs baselining before it's quiet enough to page anyone. Agents and models speed up both sides, and the behaviours worth alerting on are still credential dumping, new services, scheduled tasks and sign-ins from countries a user has no history in.

## Habits that keep detections honest

- Logs come before rules. Check that each source arrives on time with the fields your rules name, and alert when one doesn't, before you add rule number 26. [Check fields and sources](https://detection.studio/docs/principles/source-health) shows how, and the [operating model](https://detection.studio/docs/operating-model) gives the order for a new programme.
- Every rule ships with events it must match and events it must ignore, and a [CI job](https://detection.studio/docs/ci) runs both on every pull request, whether a person or a model wrote the rule.
- Put exclusions for your own tools in [filter files](https://detection.studio/docs/pipelines/filters), each with a reason, an owner and a review date, and keep the rule itself the same in every estate.
- Report the techniques you can prove you catch, week by week. An ATT&CK coverage percentage counts tags, and [Test and measure rules](https://detection.studio/docs/principles/testing) shows what to count instead.
- Give every rule one named owner, whoever or whatever wrote it.
- The examples use Sigma because one rule shows the same idea in every SIEM at once. If your team reads and reviews native SPL or KQL, keep writing it, as every technique here carries over. The [Introduction](https://detection.studio/docs/introduction) converts one rule for five SIEMs.

<DocsMap />

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
