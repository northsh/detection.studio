---
icon: start
title: Introduction
description: A practical detection engineering handbook about proving that detections work, with Sigma as the common language.
---

<!-- The user's own words: keep them as written. -->
<!-- vale off -->

Most teams today have more detections than ever, more data than ever, and an AI reading every alert. And yet, ask which attacks they can prove they'd catch, and the room goes quiet. That's not a tooling problem. It's that the habits that kept detections honest got lost along the way.

This book doesn't care what platform you run. Managed, hybrid, or a lake you built yourself on weekends, the problems are the same. Data arrives late, fields change, rules go silent, and nothing tells you.

We start with first principles, the handful of ideas every detection rests on. Then a hundred techniques attackers are using right now, each with how to prevent it, how to detect it, and test data to prove your rule actually fires.

None of this is anti AI. Let it triage, let it summarise, let it write your first draft. But someone still has to own the question of whether your detections work. This book is for that person. Maybe that's you.

<!-- vale on -->

## Purpose and audience

You may have written a query that worked through months of incidents, only to find that it went quiet the day someone renamed a field. Other failures are harder to spot. A rule can keep firing while it misses a switch written with a slash instead of a dash, or hides activity by someone using an admin account you've excluded.

Those are the kinds of problems behind the question in [Methodology](/docs/methodology). How do you know your detections work?

If you've spent most of your time investigating incidents and writing queries in your SIEM, you may have had few opportunities to see how another team tests its rules and keeps them working as the environment changes. You can try those tests here. The handbook assumes you're familiar with common attack techniques, Boolean logic, YAML, regular expressions and Git. We'll introduce the parts of Sigma you need for each example as we go. For the full language, see the [Sigma documentation](https://sigmahq.io/docs/basics/rules.html).

## Interactive examples

Most pages let you edit a Sigma rule and see it convert in your browser to SPL, KQL, ES|QL, LogQL or SQL. The examples use the same pySigma backends and versions you'd run in CI.

Below each rule you'll find events marked with the result you should expect. Try changing a modifier or removing an exclusion and watch the bar that counts how many events behave as expected. If the count drops, open the event to see what changed.

You can use the same reasoning if your team writes native queries. To try an example with events from your own environment, open it in [Detection Studio](/docs/studio).

## Getting started

Read [Methodology](/docs/methodology) for the argument, then follow [your first detection](/docs/first-detection) from a CloudTrail event to a tested rule.

<DocsMap section="Getting started" />

## The Basics

Matching, filtering and [testing](/docs/testing) take the same skills on any SIEM, down to the [Windows switch spellings](/docs/deeper/windash).

<DocsMap section="The Basics" />

## Digging deeper

Some attacks don't show in a single event. Look here for [behavioural detection](/docs/behaviour), baselines, correlation, time and resilience.

<DocsMap section="Digging deeper" />

## Detection engineering

Once you have more than a few rules, [coverage](/docs/coverage), data quality, [detection as code](/docs/detection-as-code) and health decide whether they keep working.

<DocsMap section="Detection engineering" />

## Labs

Labs runs attacks on throwaway machines and keeps what they log. Start with [the overview](/docs/labs), or go straight to [the logs to enable first](/docs/labs/log-order).

<DocsMap section="Labs" />

## Platforms

Compare the [detection architectures](/docs/platforms) first, then open the guide for your SIEM and the setup pages for the logs it collects.

<DocsMap section="Platforms" />

## Techniques

Most pages cover one attacker technique, with rules to fix and the events that test them. Start with [Office child processes](/docs/deeper/office-child-processes).

<DocsMap section="Techniques" />

## References

- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [Sigma documentation: rules](https://sigmahq.io/docs/basics/rules.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
