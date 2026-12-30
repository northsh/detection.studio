# Methodology

> The question behind every page of this handbook, and the testing discipline from software engineering that answers it.

Source: https://detection.studio/docs/methodology

A rule that converts, deploys without an error and returns zero results proves little, so how do you know your detections work? Software engineers answer the same question about code with tests. Unit tests check one function in isolation, integration tests check that components work together, regression tests stop fixed bugs from coming back, and a CI server runs all three automatically on every commit to the main branch. Detection engineering needs the same discipline.

## Zero results prove little

Silence can come from any stage between the host and the alert, from a stopped forwarder to a renamed field.

<Flow title="Silent failure points between host and alert" :steps="[
  { label: 'Activity on the host', kind: 'action', sub: 'may not have happened in the search window', group: 'Endpoint' },
  { label: 'Sensor', kind: 'service', sub: 'source not collected, command line truncated', group: 'Endpoint', etl: ['extract'] },
  { label: 'Forwarder', kind: 'service', sub: 'stopped, or delivers after the search ran', etl: ['buffer'] },
  { label: 'Parser', kind: 'service', sub: 'renamed or retyped a field', etl: ['transform'] },
  { label: 'Index', kind: 'store', sub: 'stores values with their original case', etl: ['load'] },
  { label: 'Scheduled rule', kind: 'query', sub: 'wrong assumption, changed pipeline, broad exclusion', accent: true },
]" />

You need different evidence to rule out a stopped forwarder than a wrong assumption in the rule.

- [Testing detections](https://detection.studio/docs/testing): Events the rule must match, events it must ignore and near misses.

## Rules on behaviour

Rules on behaviour last longer than rules on hashes or tool names, at the cost of more work on false positives. David Bianco's [Pyramid of Pain](https://detection.studio/docs/behaviour) ranks what a rule can key on by what it costs the attacker to change. A hash or a domain changes in seconds, and a tool name changes at the next recompile. The behaviour a technique needs, such as reading LSASS memory or creating a service, stays the same across tools.

<PyramidExplorer />

## Activity and intent

An event records what an account did and leaves out why. Event 4662 looks the same when a penetration tester, an intruder or an approved directory sync account [replicates password data](https://detection.studio/docs/deeper/dcsync). Chuvakin counts this gap between activity and intent among the reasons [detection is hard](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f).

The answer sits outside the log. Keep a list of the accounts approved to replicate, a calendar of agreed tests and a ticket for each change, and have the analyst check all of them before closing the alert. The approved accounts can go in a [filter](https://detection.studio/docs/filtering), and a test in a [filter that expires](https://detection.studio/docs/filtering#silence-a-rule-until-a-date).

## Automated attackers and generated rules

An alert that waits for an analyst can arrive after the attack ends. Intrusion reports now include large language model agents that run commands [seconds apart](https://detection.studio/docs/deeper/machine-speed). Models write detection logic too. They produce valid SPL and KQL in seconds and invent field names, so a generated rule can run without an error and match nothing. Plausible logic costs almost nothing to produce. Showing that it works against the telemetry in one particular estate remains an engineering problem, and it is the subject of this handbook.

## Repeatable evidence

Treat a detection as working only when you can show the evidence and repeat it.

1. [Scope ATT&CK](https://detection.studio/docs/coverage/scoping) to the systems and threats you have, so coverage counts techniques that apply to your estate.
2. Keep test events beside each rule and run them in CI with [automated testing](https://detection.studio/docs/detection-as-code/testing).
3. Check the deployed rule against real telemetry on a schedule, since [detection health](https://detection.studio/docs/health) decays when parsers, forwarders and schedules change.

Record what each test proved and when. A claim such as "we detect T1003.001" should point to a dated test result for a named log source.

## References

- [Anton Chuvakin: Why is Threat Detection Hard? (2020)](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f)
- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
