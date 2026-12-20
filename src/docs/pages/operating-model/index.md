---
icon: target
title: Operating model
description: Run a detection programme in order, test rules on a managed, hybrid or self-built platform, tier a large rule set, route threat reports and give every rule an owner.
badges: ["SOC", "CTI intake", "rule tiers", "owners", "AI triage"]
---

Run a new detection programme in this order, so each week adds a log, a rule or a test you can point to.

> [!TIP] Do this
> 1. Put log coverage, parsing and lag on a dashboard, as [source health](/docs/principles/source-health) shows.
> 2. Keep rules in Git, gate every merge in [CI](/docs/ci), and [test](/docs/principles/testing) each rule against a recorded attack before it pages anyone.
> 3. Onboard identity, then endpoint detection and response (EDR), then cloud control plane logs, with about 25 tested rules across them.
> 4. Give every rule an `owner`, a `tier`, a status and a level, and retire rules on evidence.
> 5. Route every CTI report to a rule, a hunt, a filter change, a log gap ticket or nothing, and write the decision down.

Make the closing reason a required dropdown on every alert, with true positive, benign true positive, false positive and duplicate. Tiering and retirement read it.

## The first 90 days

Onboard three log families and prove each with a rule that fires, since an unqueried log hides its [parsing bugs](/docs/principles/source-health) until an incident finds them. Take each rule from SigmaHQ and [vet it](/docs/packs#vet-a-third-party-rule) first.

| Weeks | Logs | Rules to start with | Loop |
| --- | --- | --- | --- |
| 1 to 4 | Entra ID or Okta sign-ins and admin audit, Active Directory security events | 5 to 6: [MFA fatigue](/docs/deeper/mfa-fatigue), [device code phishing](/docs/deeper/device-code-phishing), [OAuth consent grants](/docs/deeper/oauth-consent), new admin role assignment, [Kerberoasting](/docs/deeper/kerberoasting) | Repository, CI and one triage queue |
| 5 to 8 | EDR process, network and file events on every host | 10 to 12: [LSASS access](/docs/principles/behaviour), [encoded PowerShell](/docs/deeper/encoded), [Office child processes](/docs/deeper/office-child-processes), [LOLBin downloads](/docs/deeper/lolbin-downloads), [Defender tampering](/docs/deeper/defender-tampering), [log clearing](/docs/deeper/log-tampering) | Attack events per rule in CI, a weekly review of the noisiest rules |
| 9 to 12 | CloudTrail, Azure Activity, GCP Audit | 5 to 8: [CloudTrail stopped](/docs/deeper/cloudtrail-stopped), [IAM persistence](/docs/deeper/iam-persistence), [metadata credential theft](/docs/deeper/metadata-credentials) | Shadow mode for new rules, scheduled tests on canary hosts |

Identity goes first because most intrusions start with a stolen session or a phished login. Firewall, proxy and DNS logs wait until week 13, as EDR already records which process opened each connection. Add a [honeytoken](/docs/deeper/honeytokens) per log family to prove on day one that an alert reaches a person.

## Platform setups

Ask who fixes a log source when it stops arriving. If the vendor's support desk does, you're on a managed platform. If your team fixes some sources and a vendor fixes the rest, you're running a hybrid SIEM, and if your team fixes every one of them, from the collector to the alert, you rolled your own and own every failure. Many teams span two, such as Defender on laptops and Splunk for firewall and cloud logs, so test each source the way its section says.

### Managed platform

CrowdStrike Falcon, Google SecOps, SentinelOne and Microsoft Defender run the agent, the parser and most detection content. You can't read that content, so test it the way an attacker meets it. Replay an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test per technique on a canary host and search the console for the vendor's alert.

```powershell
Invoke-AtomicTest T1003.001 -GetPrereqs
Invoke-AtomicTest T1003.001
Invoke-AtomicTest T1003.001 -Cleanup
```

Record pass or miss with the date and agent version, since a parser update can turn a pass into a miss. Write a Sigma rule or turn on a [prevention setting](/docs/principles/prevention) for each miss, and time lag with the [canary rule](/docs/principles/source-health#a-canary-on-a-managed-platform). The [CrowdStrike](/docs/crowdstrike), [Google SecOps](/docs/secops), [SentinelOne](/docs/sentinelone) and [Defender](/docs/defender) guides deploy Sigma as custom detections.

### Hybrid SIEM

Your team runs Microsoft Sentinel, Splunk or Elastic and writes most rules, while some sources come through vendor connectors or content packs. These changes break coverage without an error.

| Change | Control |
| --- | --- |
| A connector update renames a field | Field mappings in a [pipeline](/docs/pipelines) in Git, and the empty-field checks in source health |
| A source starts arriving 40 minutes late | Lag per source, measured against each rule's look-back |
| An exclusion grows to cover a subnet | [Filter files](/docs/pipelines/filters) with an owner and a review date |
| A content pack update or console edit overwrites a rule | A nightly diff of deployed rules against `main` |

CI proves a rule's logic on merge, but a parser change can still break it a week later, so rerun each rule's true positive against production every week, the way an attacker would trigger it, as [atomics on canary hosts](/docs/principles/testing#atomics-on-canary-hosts) shows. Wait for the look-back plus the source's lag, and ticket every rule that stayed quiet. The [Sentinel](/docs/sentinel), [Splunk](/docs/splunk) and [Elastic](/docs/elastic) guides cover scheduled rules and suppression.

### Roll your own

In a [data lake](/docs/datalake), [Loki](/docs/loki), [SQLite](/docs/sqlite) or CSV exports, your team owns every stage from collector to alert. A forwarder stops, an upgrade moves a field, local time loses its zone or a webhook token expires, and nothing raises an error. Write a marker at the source on a schedule, let the normal pipeline carry it, and check that a canary rule fires and the alert reaches the channel. On Linux, `logger` writes the marker.

```bash
logger -t ds-canary "ds-canary $(date -u +%Y%m%dT%H%MZ)"
```

When the alert is missing, look for the marker in raw storage, the parsed table, the rule output and the channel, in that order. The first stage without it is the one that broke. Run one canary per source family, since a healthy syslog feed says nothing about the CloudTrail export. Store event time and ingest time in separate columns from day one.

## Tiering a large rule set

`author` often names SigmaHQ or someone who has left, so write the owner and tier into keys of their own. pySigma keeps unknown keys as custom attributes, which a [pipeline](/docs/pipelines#settings-per-rule) can route on.

```yaml [rules/identity/entra-admin-role-added.yml]
title: Entra ID admin role assigned outside PIM
author: Contoso detection engineering
owner: identity-detection
tier: 1
status: stable
level: high
```

Fail CI when a rule has no owner, and add a `CODEOWNERS` entry per folder as [managing rule packs](/docs/packs#ownership-and-review) sets up.

```bash
grep -rL --include='*.yml' '^owner:' rules/
```

The tier decides where an alert goes.

| Tier | Status | Level | Destination | Review |
| --- | --- | --- | --- | --- |
| 1 | `stable` | `high`, `critical` | Pages on-call | Every true and false positive |
| 2 | `test` or `stable` | `medium` | Triage queue, same day | Monthly volume check |
| 3 | `test` | `low` | Risk score only ([scoring](/docs/operating-model/scoring)) | Quarterly |
| Shadow | `experimental` | any | Recorded without paging | Until promotion or retirement |

Retire rules quarterly on the closing reasons.

| Signal over 90 days | Action |
| --- | --- |
| Zero matches, log source healthy | Keep it if its attack test passes |
| Zero matches, log source missing | Mark `unsupported`, then fix the log or remove the rule |
| Over 95% false positives after two tuning rounds | Move to tier 3 or to a scheduled hunt |
| Replaced by a broader rule | Mark `deprecated` and name the replacement in `related` |
| Owner left, unclaimed after 30 days | Remove it from the deployed set |

## CTI intake

Most threat reports should change nothing in the repository. Score each technique from 0 to 2 on three questions to show why, as the worked example in [attackers](/docs/principles/attackers) does.

| Question | 0 | 1 | 2 |
| --- | --- | --- | --- |
| Relevance to your estate | Platform you don't run | Platform you run, other sector | Your platform, your sector or a supplier |
| Observability in your [logs](/docs/principles/collection#techniques-your-logs-can-observe) | No log source | Log exists, field missing or unparsed | Field parsed and searchable |
| Durability on the [Pyramid of Pain](/docs/principles/behaviour#the-pyramid) | Hash, IP or domain | Tool or artifact | Technique |

Then route it.

| Relevance | Observability | Durability | Outcome |
| --- | --- | --- | --- |
| 0 | any | any | Nothing. File the report |
| 1 or 2 | 0 | any | Log gap ticket for the platform team |
| 1 or 2 | 1 or 2 | 0 | Indicator of compromise (IOC) lookup with a 30-day expiry, plus a 90-day retro hunt |
| 1 | 1 or 2 | 1 or 2 | Hunt once, and write a rule if the hunt finds benign noise you can filter |
| 2 | 2 | 1 or 2 | Rule, starting in shadow |
| any | 2 | 2 | Check existing rules first. A filter that excludes the attacker's path is a filter bug |

A report of `rundll32.exe` loading `comsvcs.dll` against LSASS rarely needs a new rule, but a file in `filters/` may exclude the parent process or path it shows.

## Models and agents

Models draft rules and summarise alerts fast, and they invent field names. The [model-written rule](/docs/why#model-written-rules) converts without an error and matches nothing, so it gets the same CI gate as a person's.

| Task | Use a model | Keep a person on it |
| --- | --- | --- |
| Draft a rule from a report | With your field list and three example events in the prompt | Review, and the attack test must pass |
| Extract techniques from a report | As the first pass of intake scoring | Relevance scoring |
| Summarise an alert | With links to the raw events | Closing the alert |
| Write filters | Draft only | Every merge to `filters/`, as a wrong exclusion blinds a rule without an error |
| Decide containment | No | A responder |

### Owning efficacy

A model triaging alerts reads only the alerts that fire, so a rule that stopped matching after a parser change looks like a quiet week. The person in the rule's `owner` key signs it off as coverage when it fires on the recorded attack, stays quiet on a normal week and reads a healthy source. On a [managed platform](#managed-platform) that includes the vendor detections the team relies on, and on a [self-built pipeline](#roll-your-own) every stage from collector to alert. Send the owner every miss from the [weekly test run](/docs/principles/testing), and count the technique as lost until they fix it.

## References

- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [SpecterOps: Detection Spectrum](https://specterops.io/blog/2020/02/21/detection-spectrum/)
- [SpecterOps: Detection in Depth](https://specterops.io/blog/2020/05/08/detection-in-depth/)
- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
