---
icon: book
title: Methodology
description: The question behind every page of this handbook, and the testing discipline from software engineering that answers it.
---

How do you know your detections work? Software engineers answer the same question about code with tests. Unit tests check one function in isolation, integration tests check that components work together, regression tests stop fixed bugs from coming back, and a CI server runs all three automatically on every commit to the main branch. Detection engineering needs the same discipline, because a rule that converts, deploys without an error and returns zero results proves little about whether it works.

## Zero results prove little

A rule that stays silent has several possible explanations.

<Flow title="Silent failure points between host and alert" :steps="[
  { label: 'Activity on the host', sub: 'may not have happened in the search window', group: 'Endpoint' },
  { label: 'Sensor', sub: 'source not collected, command line truncated', group: 'Endpoint', etl: ['extract'] },
  { label: 'Forwarder', sub: 'stopped, or delivers after the search ran', etl: ['buffer'] },
  { label: 'Parser', sub: 'renamed or retyped a field', etl: ['transform'] },
  { label: 'Index', sub: 'stores values with their original case', etl: ['load'] },
  { label: 'Scheduled rule', sub: 'wrong assumption, changed pipeline, broad exclusion', accent: true },
]" />

- The behaviour did not happen in the window searched.
- The log source isn't collected, or stopped arriving.
- A parser update renamed the field the rule reads.
- The command line was truncated before it reached the SIEM.
- The query rests on a wrong assumption, such as case-sensitive matching.
- The processing pipeline changed.
- An exclusion removes the activity the rule was written for.
- Events arrived after the scheduled search had moved past their time window.

Each cause needs different evidence to rule out. [Testing detections](/docs/testing) shows the minimum set of tests: events the rule must match, events it must ignore and near misses.

## Rules on behaviour

David Bianco's [Pyramid of Pain](/docs/behaviour) ranks what a rule can key on by what it costs the attacker to change. A hash or a domain changes in seconds, and a tool name changes at the next recompile. The behaviour a technique needs, such as reading LSASS memory or creating a service, stays the same across tools, so rules on behaviour last longer, at the cost of more work on false positives.

## Automated attackers and generated rules

Intrusion reports now include large language model agents that run commands [seconds apart](/docs/deeper/machine-speed). An alert that waits for an analyst can arrive after the attack ends. Models write detection logic too. They produce valid SPL and KQL in seconds and invent field names, so a generated rule can run without an error and match nothing. Plausible logic costs almost nothing to produce. Showing that it works against the telemetry in one particular estate remains an engineering problem, and it is the subject of this handbook.

## Repeatable evidence

Treat a detection as working only when you can show the evidence and repeat it.

1. [Scope ATT&CK](/docs/coverage/scoping) to the systems and threats you have, so coverage counts techniques that apply to your estate.
2. Keep test events beside each rule and run them in CI with [automated testing](/docs/detection-as-code/testing).
3. Check the deployed rule against real telemetry on a schedule, since [detection health](/docs/health) decays when parsers, forwarders and schedules change.

Record what each test proved and when. A claim such as "we detect T1003.001" should point to a dated test result for a named log source.

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
