---
icon: start
title: Prologue
description: Prove which of your detections still fire, so the models and analysts triaging alerts can trust what they see.
---

Models can triage your alerts, and many teams already let them. A model only sees the alerts your rules raise, though, and nothing tells it about the rule that stopped firing last month. These docs cover the engineering underneath: knowing which techniques you can prove you catch, which ones you only hope you do, and rerunning that list every week.

<CoverageExplorer />

## Three circles

A technique is covered only where three things overlap. Attackers use it, you collect the log that records it, and a rule matches that log. Each circle shrinks without an error. A parser update renames a field, a forwarder falls 20 minutes behind a 15-minute search, or an exclusion grows until it matches the attack, and the rule keeps running while it catches nothing. [Three circles of coverage](/docs/principles) lets you shrink each circle and watch the middle go with it.

## Detection engineering in 2027

Three changes since the last decade reached the people who write rules.

| Change | Effect on rules |
| --- | --- |
| Intrusion reports include [language model agents](/docs/deeper/machine-speed) holding the shell | Recon arrives in bursts seconds apart, with [labelled banners](/docs/deeper/agent-banners) and [guessed names](/docs/deeper/hallucinations) a human operator rarely leaves, and the burst ends before an analyst opens the alert |
| Models draft most first versions of a rule | Queries run without an error and match nothing when the model invents a field name, so [review and test events](/docs/why#model-written-rules) carry the load typing used to |
| Ingest grows faster than SIEM budgets | Teams send more data to [SQL data lakes](/docs/datalake), and every forwarder, parser and queue between the event and the rule is one more place for the rule to [go silent](/docs/late-events) |

The [Pyramid of Pain](/docs/principles/behaviour) still decides how long a rule lives. A rule on a hash or a tool name breaks when the attacker recompiles, and a rule on behaviour survives new tools once you've baselined it.

## Models triage, people own efficacy

Hand alert triage, report summaries and first drafts of rules and tests to models. Keep a named person responsible for each detection, deciding what counts as covered and signing off the weekly report of proven, hoped-for and missing techniques. That report is the one to show leadership, and [Measure proven coverage](/docs/principles/measure) builds it.

## Teams these docs are for

These docs are written for security teams in organisations of about 1,000 people or more, and for smaller teams with someone keen to run their own ingestion pipeline. The method is the same whoever runs the SIEM, and the part that stays yours changes with the setup.

| Setup | Still yours |
| --- | --- |
| [Managed platform](/docs/setup/managed): CrowdStrike, Google SecOps, SentinelOne, Defender | Coverage gaps, custom rules, and testing what the vendor catches from the outside |
| [Hybrid SIEM](/docs/setup/hybrid): Sentinel, Splunk, Elastic | Field mapping, ingestion lag, exclusions and rule drift |
| [Roll your own](/docs/setup/self-built): a data lake, Loki, SQLite, exported CSVs | The whole pipe, from collection to alert |

The examples use Sigma because one rule shows the same idea in every SIEM at once, and the [Introduction](/docs/introduction) converts one for five of them. If your team reads and reviews native SPL or KQL, keep writing it, as every technique here carries over.

<DocsMap />

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
