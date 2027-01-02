# Introduction

> A practical detection engineering handbook about proving that detections work, with Sigma as the common language.

Source: https://detection.studio/docs

<!-- The user's own words: keep them as written. -->
<!-- vale off -->

Most teams today have more detections than ever, more data than ever, and an AI reading every alert. And yet, ask which attacks they can prove they'd catch, and the room goes quiet. That's not a tooling problem. It's that the habits that kept detections honest got lost along the way.

This book doesn't care what platform you run. Managed, hybrid, or a lake you built yourself on weekends, the problems are the same. Data arrives late, fields change, rules go silent, and nothing tells you.

We start with first principles, the handful of ideas every detection rests on. Then a hundred techniques attackers are using right now, each with how to prevent it, how to detect it, and test data to prove your rule actually fires.

None of this is anti AI. Let it triage, let it summarise, let it write your first draft. But someone still has to own the question of whether your detections work. This book is for that person. Maybe that's you.

<!-- vale on -->

## Purpose and audience

This handbook covers the parts of detection engineering that practitioners usually learn from incidents and missed alerts. A command-line match misses a switch written with a slash instead of a dash, an exclusion for an admin account also removes the attacker who stole it, and a rule that returns nothing turns out to read a renamed field. Each article returns to the question set out in [Methodology](https://detection.studio/docs/methodology), how do you know your detections work?

You should already know the common attack techniques, have investigated incidents and write queries in your SIEM, but you may have rarely tested and maintained detections as a system. The handbook doesn't teach Boolean logic, YAML, regular expressions or Git, and it links to the [Sigma documentation](https://sigmahq.io/docs/basics/rules.html) for the full language.

## Interactive examples

Most pages build a Sigma rule that converts in your browser to SPL, KQL, ES|QL, LogQL or SQL as you edit it. The conversion uses the same pySigma backends and versions you would run in CI. Test events sit below each rule. Each is marked as one the rule must match or ignore, and the bar counts how many behave as expected. Change a modifier, delete an exclusion or edit an event, and the count moves. If your team writes native queries, the reasoning carries over, and every block opens in [Detection Studio](https://detection.studio/docs/studio) for your own events.

## Getting started

Read [Methodology](https://detection.studio/docs/methodology) for the argument, then follow [your first detection](https://detection.studio/docs/first-detection) from a CloudTrail event to a tested rule.

<DocsMap section="Getting started" />

## The Basics

Matching, filtering and [testing](https://detection.studio/docs/testing) take the same skills on any SIEM, down to the [Windows switch spellings](https://detection.studio/docs/deeper/windash).

<DocsMap section="The Basics" />

## Digging deeper

Some attacks don't show in a single event. Look here for [behavioural detection](https://detection.studio/docs/behaviour), baselines, correlation, time and resilience.

<DocsMap section="Digging deeper" />

## Detection engineering

Once you have more than a few rules, [coverage](https://detection.studio/docs/coverage), data quality, [detection as code](https://detection.studio/docs/detection-as-code) and health decide whether they keep working.

<DocsMap section="Detection engineering" />

## Labs

Labs runs attacks on throwaway machines and keeps what they log. Start with [the overview](https://detection.studio/docs/labs), or go straight to [the logs to enable first](https://detection.studio/docs/labs/log-order).

<DocsMap section="Labs" />

## Platforms

Compare the [detection architectures](https://detection.studio/docs/platforms) first, then open the guide for your SIEM and the setup pages for the logs it collects.

<DocsMap section="Platforms" />

## Techniques

Most pages cover one attacker technique, with rules to fix and the events that test them. Start with [Office child processes](https://detection.studio/docs/deeper/office-child-processes).

<DocsMap section="Techniques" />

## References

- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [Sigma documentation: rules](https://sigmahq.io/docs/basics/rules.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
