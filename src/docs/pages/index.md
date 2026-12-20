---
icon: start
title: Introduction
description: A detection engineering handbook for people who own whether their detections work, with Sigma as the common language.
---

<!-- The user's own words: keep them as written. -->
<!-- vale off -->

Most teams today have more detections than ever, more data than ever, and an AI reading every alert. And yet, ask which attacks they can prove they'd catch, and the room goes quiet. That's not a tooling problem. It's that the habits that kept detections honest got lost along the way.

This book doesn't care what platform you run. Managed, hybrid, or a lake you built yourself on weekends, the problems are the same. Data arrives late, fields change, rules go silent, and nothing tells you.

We start with first principles, the handful of ideas every detection rests on. Then a hundred techniques attackers are using right now, each with how to prevent it, how to detect it, and test data to prove your rule actually fires.

None of this is anti AI. Let it triage, let it summarise, let it write your first draft. But someone still has to own the question of whether your detections work. This book is for that person. Maybe that's you.

<!-- vale on -->

## Scope

Detection engineering starts with what an attacker would have to do in your environment. Then you make sure those actions reach a log. Only after that do you write the searches that alert when they happen. Most of the effort goes into the first two parts, and [Measuring coverage](/docs/coverage) shows how each of the three can shrink without an error, from a dropped log source to a field a parser renamed.

The examples are Sigma rules that convert in the browser as you edit them. They produce SPL, KQL, ES|QL, LogQL and SQL on the same pySigma backends you'd run in CI. If your team writes native queries, every technique here carries over. [Anatomy of a detection](/docs/anatomy) shows where Sigma helps and where a native query is the better tool.

By 2027 the work around each rule has changed:

- Intrusion reports now include large language model agents holding the shell. They run reconnaissance in bursts a few seconds apart, wrap output in [labelled banners](/docs/deeper/agent-banners) and act on [hallucinated names](/docs/deeper/hallucinations), and each trace makes a rule. The [machine-speed](/docs/deeper/machine-speed) page covers the tempo, and [Risk scoring and routing](/docs/scoring) covers where an alert goes when the burst is over before an analyst opens it.
- Models draft most first versions of rules. They write valid SPL and KQL in seconds and invent field names, so a query can run without an error and match nothing. [Model-written rules](/docs/anatomy#model-written-rules) shows one.
- Ingest grows faster than SIEM budgets, so many teams keep only alerting data in the SIEM and query the rest with SQL in object storage. [SQL data lakes](/docs/datalake) converts the same rules for Athena, Databricks and ClickHouse. Every extra hop is another way for a rule to go quiet, through a parser change, a forwarder that stops or [events that arrive late](/docs/time).

## Sections

| Section | Contents | Start with |
| --- | --- | --- |
| Getting started | The method, the Studio and a first rule with test events and a filter | [Your first detection](/docs/first-detection) |
| Platforms | How Splunk, Elastic, Sentinel, Defender, SecOps, CrowdStrike, SentinelOne, Loki, data lakes, SQLite and Cloudflare change the way you write a rule | [Detection architectures](/docs/platforms) |
| Detection engineering | Telemetry, writing, filtering, testing, coverage, detection as code, health and scoring | [Log collection](/docs/log-collection) |
| Digging deeper | Behavioural detection, baselines, correlation, time and resilience | [Behavioural detection](/docs/behaviour) |
| Log sources | Collection and fields for Okta, Entra ID, Google Workspace, AWS and GitHub | [AWS](/docs/sources/aws) |
| Techniques | One attacker technique per page, each with a live rule and test events | [Office child processes](/docs/deeper/office-child-processes) |

## References

- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
