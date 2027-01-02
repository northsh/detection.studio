---
icon: book
title: Methodology
description: The question behind every page of this handbook, and the testing discipline from software engineering that answers it.
---

Yesterday your team ran a test to see whether you'd spot someone replicating password data from a domain controller. The analyst on duty saw nothing in the queue. When you check the scheduled search, you find that it ran on time and finished without an error. What did it miss?

It helps to work back from an event you expected to see. If you can find it in the domain controller's log, you have something concrete to follow through the forwarder, the parser and the search. You can also save a copy and use it to check the rule each time you make a change.

Software teams make a useful distinction here. Checking the rule against the saved event is like a unit test for one function. When you run the converted search in the SIEM against a copy of the same event, you're doing an integration test that also checks how the query and the fields your parser produces work together.

If you find a mistake, keep the event that exposed it as a regression test and have CI run those checks on each commit to the main branch.

## Zero results prove little

As you follow the event through the diagram, consider how far it would get if the forwarder stopped. Then try the same exercise with a parser that renamed one field. In both cases the search could return zero results.

<Flow title="Silent failure points between host and alert" :steps="[
  { label: 'Activity on the host', kind: 'action', sub: 'may not have happened in the search window', group: 'Endpoint' },
  { label: 'Sensor', kind: 'service', sub: 'source not collected, command line truncated', group: 'Endpoint', etl: ['extract'] },
  { label: 'Forwarder', kind: 'service', sub: 'stopped, or delivers after the search ran', etl: ['buffer'] },
  { label: 'Parser', kind: 'service', sub: 'renamed or retyped a field', etl: ['transform'] },
  { label: 'Index', kind: 'store', sub: 'stores values with their original case', etl: ['load'] },
  { label: 'Scheduled rule', kind: 'query', sub: 'wrong assumption, changed pipeline, broad exclusion', accent: true },
]" />

Start with the original record. If the domain controller logged the request but you can't find any events from that machine in the index for the period when the test ran, it's worth checking the forwarder. A renamed field leaves a different clue. You may find a full day's worth of events, including the one you wanted, once you stop searching by the field name the rule uses.

<Cards>
<Card href="/docs/testing">Events the rule must match, events it must ignore and near misses.</Card>
</Cards>

## Rules on behaviour

Even when the right fields reach the SIEM, your choice of field affects how long the rule stays useful. A search for the hash of the program used in yesterday's test may tell you little about another program that can do the same work.

David Bianco's [Pyramid of Pain](/docs/behaviour) ranks the evidence you might use by how much effort it takes an attacker to change it. As you move up the diagram from hashes and domains, consider which actions you'd still expect to see if someone renamed or rebuilt a tool. Reading LSASS memory and creating a service are examples of behaviour that several tools share. Legitimate software can do those things too, so you may need to spend more time investigating false positives.

<PyramidExplorer />

## Activity and intent

Back on the domain controller, suppose you've found the event and confirmed that your rule matches it. Event 4662 can look much the same whether a penetration tester, an intruder or an approved directory sync account [replicates password data](/docs/deeper/dcsync). You still need to establish who authorised the request. Anton Chuvakin describes this [need to detect intent](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f) as one reason detection is hard.

Give the analyst a way to check which accounts are authorised to replicate, when the team agreed to run the test and which ticket covers the change. If those checks explain the activity, you can decide whether to put the approved accounts in a [filter](/docs/filtering) or cover the test with a [filter that expires](/docs/filtering#silence-a-rule-until-a-date).

## Automated attackers and generated rules

The sooner you can give the analyst that context, the more useful it becomes. Some intrusion reports describe large language model agents issuing commands [seconds apart](/docs/deeper/machine-speed). By the time an analyst opens the alert, the activity may be over.

You may also be using a model to draft the detection. A model can produce plausible SPL or KQL in seconds and still invent a field name. Depending on the engine, the query may run without an error and return nothing. Trying it against the event you saved from the domain controller gives you a way to check that assumption before you deploy it.

## Repeatable evidence

Keep the evidence from yesterday's test. When a colleague asks whether the same rule would pick up a request on a different domain controller, it's much easier to repeat the test together if you can show them which event to look for and where it should appear.

To extend those checks to the other systems you look after, start with the techniques that apply to each one.

1. [Scope ATT&CK](/docs/coverage/scoping) to the systems and threats you have, so coverage counts techniques that apply to your estate.
2. Keep test events beside each rule and run them in CI with [automated testing](/docs/detection-as-code/testing).
3. Check the deployed rule against real telemetry on a schedule, since [detection health](/docs/health) decays when parsers, forwarders and schedules change.

Record what each test proved and when. A claim such as "we detect T1003.001" should point to a dated test result for a named log source.

## References

- [Anton Chuvakin: Why is Threat Detection Hard? (2020)](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f)
- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [ASD's ACSC and partners: Best practices for event logging and threat detection (2024)](https://cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [MITRE ATT&CK](https://attack.mitre.org/)
