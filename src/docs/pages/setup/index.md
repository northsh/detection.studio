---
icon: community
title: Team setups
description: Find which of three setups your team runs, what the platform handles in each, and how you test detection efficacy there.
---

The same Sigma rule can run in a managed endpoint detection and response (EDR) console, in a SIEM your team tunes, or over a lake you built from exported logs. The setups differ in how much of the path from host to alert you can see, and so in how you prove a rule still fires. Find the row that matches your team and read that page.

| Setup | Examples | The platform handles | Still yours | How you test efficacy |
| --- | --- | --- | --- | --- |
| [Managed platform](/docs/setup/managed) | CrowdStrike, Google SecOps, SentinelOne, Defender | Collection, parsing, many vendor detections | Coverage gaps, custom rules, knowing which techniques the vendor content catches | Replay attack samples and time how long a known harmless event takes to appear |
| [Hybrid SIEM](/docs/setup/hybrid) | Sentinel, Splunk, Elastic with some managed sources | Search, storage, some content packs | Field mapping, ingestion lag, exclusions, rule drift | Scheduled test runs per rule, plus source health checks |
| [Roll your own](/docs/setup/self-built) | Data lake, Loki, SQLite, exported CSVs | Nothing by default | Collection, parsing, timestamps, rules and alerting | End to end, from collection to alert, on every run |

## Finding your setup

Ask who fixes it when a log source stops arriving. If the vendor's support desk fixes it, you're on a managed platform, even if you write some custom rules there. If your own platform team fixes some sources and a vendor fixes others, you're hybrid. If you fix it yourself, you rolled your own.

Many teams span two rows, such as Defender on laptops and Splunk for firewall, identity and cloud logs. Read both pages and test each source the way its row says.

## One report in every setup

Every setup ends with the same report. It lists the techniques you can prove you catch, the ones you hope you catch and the ones you know you miss. [Measuring efficacy](/docs/principles/measure) shows how to build it. The setup only changes how far down the pipe your tests reach.

<Cards>
<Card title="Managed platforms" icon="shield" href="/docs/setup/managed">CrowdStrike, Google SecOps, SentinelOne and Defender. Test the vendor's content from outside and write rules for the gaps.</Card>
<Card title="Hybrid SIEMs" icon="database" href="/docs/setup/hybrid">Sentinel, Splunk and Elastic. Guard field mappings, lag, exclusions and rule versions.</Card>
<Card title="Roll your own" icon="cloud" href="/docs/setup/self-built">Data lakes, Loki, SQLite and CSV exports. Test every stage from collection to alert.</Card>
</Cards>

## References

- [SigmaHQ: Sigma rule repository](https://github.com/SigmaHQ/sigma)
- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
