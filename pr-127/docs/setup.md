# Team setups

> Find which of three setups your team runs, what the vendor handles in each, and the test that proves your rules still fire there.

Source: https://detection.studio/docs/setup

The same Sigma rule can run in a managed endpoint detection and response (EDR) console, in a SIEM your team tunes, or over a lake you built from exported logs. The setups differ in how much of the path from host to alert you can see, and so in the test that proves a rule still fires.

## Finding your setup

Ask who fixes it when a log source stops arriving. If the vendor's support desk fixes it, you're on a managed platform. If your platform team fixes some sources and a vendor fixes others, you're hybrid, and if your team fixes every source, you rolled your own. Many teams span two, such as Defender on laptops and Splunk for firewall, identity and cloud logs, so test each source the way its section says.

## Managed platform

CrowdStrike Falcon, Google SecOps, SentinelOne and Microsoft Defender run the agent, the parser and most of the detection content, and hide the pipe between them.

| The vendor runs | Your team owns |
| --- | --- |
| Agent code, collection and parsing | Which hosts, tenants and cloud accounts have an agent or connector |
| Vendor detections and their tuning | Knowing which techniques those detections catch in your estate |
| Search, storage and uptime | Custom rules for the gaps, and every exclusion you add |

You can't read most vendor content, so test it the way an attacker meets it. Replay an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test per technique on a canary host and search the console for the vendor's alert.

```powershell
Invoke-AtomicTest T1003.001 -GetPrereqs
Invoke-AtomicTest T1003.001
Invoke-AtomicTest T1003.001 -Cleanup
```

Record pass or miss with the date and agent version, since a parser update can turn last quarter's pass into a miss. Write a Sigma rule for each miss, or turn on a [prevention setting](https://detection.studio/docs/principles/prevention) where the vendor offers one. Tell responders and any managed detection service which hosts run tests and when. The console won't show lag either, so time it with the [canary rule](https://detection.studio/docs/principles/source-health#a-canary-on-a-managed-platform).

The [CrowdStrike](https://detection.studio/docs/crowdstrike), [Google SecOps](https://detection.studio/docs/secops), [SentinelOne](https://detection.studio/docs/sentinelone) and [Defender](https://detection.studio/docs/defender) guides convert Sigma into each console's language and deploy it as a custom detection.

## Hybrid SIEM

Your team runs Microsoft Sentinel, Splunk or Elastic and writes most rules, while some sources arrive through vendor connectors or content packs.

| The SIEM or vendor runs | Your team owns |
| --- | --- |
| Search and storage | Field mappings, kept in a [pipeline](https://detection.studio/docs/pipelines) in Git |
| Vendor connectors and their parsers | Lag per source against each rule's look-back |
| Content packs | Exclusions, kept in [filter files](https://detection.studio/docs/pipelines/filters) with an owner and a review date |
| Console edits by anyone with access | Deployed rules that match `main`, checked with a nightly diff |

Each of these breaks coverage without an error. A connector update renames a field, a source starts arriving 40 minutes late, an exclusion grows to cover a subnet, or a content pack update overwrites a rule. [Source health](https://detection.studio/docs/principles/source-health) has the checks for empty fields and lag.

[CI](https://detection.studio/docs/ci) proves each rule's logic on every merge, and a parser change can still break it in production a week later. Rerun each rule's true positive in production on a schedule, as [atomics in production](https://detection.studio/docs/principles/testing#atomics-on-canary-hosts) shows. Wait for the rule's look-back plus the source's measured lag, and open a ticket for each rule that stayed quiet.

The [Sentinel](https://detection.studio/docs/sentinel), [Splunk](https://detection.studio/docs/splunk) and [Elastic](https://detection.studio/docs/elastic) guides cover each SIEM's scheduled rules and suppression.

## Roll your own

Teams that store logs themselves in a data lake, Loki, SQLite or CSV exports own every stage, and nothing arrives parsed, timestamped or alerted by default.

| Stage | Breaks when |
| --- | --- |
| Collection | A forwarder stops, or the credentials for a cloud export expire |
| Parsing | A log format changes after an upgrade and a field ends up in the wrong column |
| Timestamps | Local time is stored without a zone, or ingest time is stored as event time |
| Rules | A rule expects a field your table doesn't have |
| Alerting | A scheduler job fails, or a webhook token expires |

Test the whole path on every run. Write a marker at the source on a schedule, let the normal pipeline carry it, and check that a canary rule fires and the alert reaches the channel. On a Linux host, `logger` writes a syslog line to match on.

```bash
logger -t ds-canary "ds-canary $(date -u +%Y%m%dT%H%MZ)"
```

When the canary alert is missing, search for the marker in raw storage, then the parsed table, the rule output and the alert channel. The first stage without it is the one that broke. Run one canary per source family, as a healthy syslog feed says nothing about the CloudTrail export, and store event time and ingest time in separate columns from day one.

The [SQL data lake](https://detection.studio/docs/datalake), [Loki](https://detection.studio/docs/loki) and [SQLite](https://detection.studio/docs/sqlite) guides cover each store.

Every setup ends with the same report of proven, hoped-for and missing coverage, built as [testing](https://detection.studio/docs/principles/testing) describes.

## References

- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [SigmaHQ: Sigma rule repository](https://github.com/SigmaHQ/sigma)
- [man7.org: logger(1)](https://man7.org/linux/man-pages/man1/logger.1.html)
