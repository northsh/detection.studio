---
icon: book
title: Methodology
description: The principles behind every page, from the attacker behaviour a rule targets to the owner who keeps it working.
---

A technique is covered only where three things overlap: attackers use it, a log you collect records it, and a rule you run matches that log. [Measuring coverage](/docs/coverage) lets you watch each circle shrink. The principles below keep all three in place.

## Threat modelling

Start from what an attacker would have to do in your environment, using ATT&CK and the intrusion reports that name your sector. The [Pyramid of Pain](/docs/behaviour) still decides how long a rule lives. A rule on a hash or a tool name breaks when the attacker recompiles. A rule on behaviour survives new tools and recompiled binaries, and the behaviours that still deserve an alert on their own are credential dumping, new services, scheduled tasks and sign-ins from countries a user has no history in.

Where a control can block the technique outright, block it. Keep a rule for the attempt and for the control being turned off. [Detection resilience](/docs/resilience) separates the three outcomes.

## Telemetry

Logs come before rules. Check that each source arrives on time with the fields your rules name, and alert when one doesn't, before you add rule number 26. [Log collection](/docs/log-collection), [Schemas and field mapping](/docs/schemas) and [Data quality](/docs/data-quality) cover the path from host to index.

## Detection logic

Write the rule against behaviour, then [baseline it](/docs/baselining) until it is quiet enough to page someone. Put exclusions for your own tools in [filter files](/docs/filtering), each with a reason, an owner and a review date. Keep the rule itself the same in every estate. [Writing detections](/docs/writing) covers matching and field choice.

The examples use Sigma because one rule shows the same idea in every SIEM at once. If your team reads and reviews native SPL or KQL, keep writing it, as every technique here carries over.

## Validation

Every rule ships with events it must match and events it must ignore, and a [CI job](/docs/detection-as-code/deployment) runs both on every pull request, whether a person or a model wrote the rule. A passing fixture proves the logic. A detonation in a sandbox account also proves the field names. [Testing detections](/docs/testing) covers both.

Report the techniques you can prove you catch, week by week. An ATT&CK coverage percentage counts tags, so count tested rules on sources that arrive instead.

## Maintenance

Give every rule one named owner, whoever or whatever wrote it. Rules go silent without an error when a parser changes, a forwarder stops or events arrive late, and a silent rule looks the same as a quiet network on a security operations centre dashboard or in a weekly alert count. [Detection health](/docs/health) covers canaries and source monitoring, and [Detection as code](/docs/detection-as-code) covers the repository, review and ownership.

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
