---
icon: target
title: Operating model
description: Run a detection programme with log health and automation first, tier a large rule set, route threat reports, and decide where AI triage fits and who owns efficacy.
badges: ["SOC", "log health", "CTI intake", "rule tiers", "AI triage"]
---

A new security operations centre (SOC) team inherits a SIEM with more data than anyone has looked at and a rule pack of 3,000 rules. It also gets a feed of cyber threat intelligence (CTI) reports that arrive faster than anyone can read them. Get the order right. Logs you can trust come first, automation second and rules third, so each week adds a log, a rule or a test you can point to.

> [!TIP] Do this
> 1. Put log coverage, parsing and ingest lag on a dashboard, and write a recovery playbook for each way they fail.
> 2. Keep rules in Git, gate every merge in [CI](/docs/ci), and test each rule against recorded attack events before it pages anyone.
> 3. Collect identity, endpoint detection and response (EDR) and cloud control plane logs, deploy 25 tested rules, then grow from SigmaHQ [rule packs](/docs/packs) with filters.
> 4. Give every rule an owner, a status and a level, and retire rules whose alerts close as false positives.
> 5. Route every CTI report to a rule, a hunt, a filter change or nothing, and write the decision down.
> 6. Let models triage alerts, and name a person who owns whether each rule still fires.
> 7. Report log coverage, efficacy, false positive rate and response times. Skip the ATT&CK coverage percentage.

## Log health before rules

A rule over a log that stopped arriving, lost a field or shows up an hour late fails without an error. Track three measures per source on one dashboard over time, and write the playbook for each failure before the first rule pages anyone. [Log sources](/docs/sources) covers how each log reaches the SIEM and where it breaks.

| Measure | Dashboard panel | Failure and first response |
| --- | --- | --- |
| Coverage | Reporting hosts per source against the asset inventory, per hour | A source goes silent. Check the agent, the forwarder and expired credentials, then run the [silent hosts](/docs/deeper/silent-hosts#hosts-that-stopped-sending) query |
| Correctness | Share of events with each rule field parsed, and event time minus host time | A parser breaks after an agent or application upgrade. Roll the parser back and replay a sample before re-enabling it |
| Lag | Ingest time minus event time, median and 95th percentile per source | Lag grows past a rule's look-back. Find the queue that backs up, and widen the look-back as [late events](/docs/late-events) shows |

Give each playbook an owner and a list of the rules it blinds. When the on-call analyst sees a quiet week, the dashboard tells them whether attackers went quiet or the parser did.

## Automation before scale

Rules as code, CI and automated tests come before the 26th rule. A rule edited in the SIEM console has no review, no history and no test, and at 300 rules the team can't tell which edit broke which alert. Start each piece small.

| Piece | Minimum version | Upgrade later |
| --- | --- | --- |
| Repository | `rules/`, `filters/`, `pipelines/`, `tests/` in Git | Split by owner with `CODEOWNERS` |
| CI | `sigma check` and the [attack check](/docs/ci#attack-check) | Engine tests, deployment from `main` |
| Testing | Recorded attack events per rule | [Scheduled atomics](#atomics-in-production) in the estate |
| Triage | One queue, one on-call analyst, a closing reason on every alert | Risk scoring and grouping |
| Feedback | A weekly 30-minute review of the noisiest rules | Tuning requests as pull requests |

The closing reason is the field you'll use most. Without it you can't tell a rule that fires on administrators from a rule that catches attackers, so make it a required dropdown with four values: true positive, benign true positive, false positive and duplicate.

## The first 90 days

You'll be tempted to onboard every log on day one. Onboard three log families instead and prove each one with a rule that fires, as an unqueried log hides parsing and field mapping bugs until an incident finds them.

| Weeks | Logs | Rules | Loop |
| --- | --- | --- | --- |
| 1 to 4 | Identity provider sign-ins and admin audit (Entra ID, Okta), Active Directory security events | 8 to 10 identity rules | Repository, CI and one triage queue |
| 5 to 8 | EDR process, network and file events on every server and laptop | 10 to 12 endpoint rules | Attack events per rule in CI, a weekly tuning review |
| 9 to 12 | Cloud control plane (CloudTrail, Azure Activity, GCP Audit) | 5 to 8 cloud rules | Shadow mode for new rules, scheduled atomics |

Identity goes first, as most intrusions you'll see start with a stolen session or a phished login, and the identity provider logs every one of them. Firewall, proxy and DNS logs can wait until week 13. They're high volume and low signal, and your EDR already records which process opened each connection.

### Rules for the first 25

Pick rules a responder can act on in minutes, with few known benign sources in your estate. The table names behaviours, so take the rule for each from SigmaHQ and [vet it](/docs/packs#vet-a-third-party-rule) first.

| Log | Behaviours to alert on | Pages |
| --- | --- | --- |
| Identity | [MFA fatigue](/docs/deeper/mfa-fatigue), [device code phishing](/docs/deeper/device-code-phishing), [OAuth consent grants](/docs/deeper/oauth-consent), new admin role assignment, [Kerberoasting](/docs/deeper/kerberoasting) | 5 to 6 rules |
| Endpoint | [LSASS access](/docs/principles/behaviour), [encoded PowerShell](/docs/deeper/encoded), [Office child processes](/docs/deeper/office-child-processes), [LOLBin downloads](/docs/deeper/lolbin-downloads), [Defender tampering](/docs/deeper/defender-tampering), [log clearing](/docs/deeper/log-tampering) | 10 to 12 rules |
| Cloud | [CloudTrail stopped](/docs/deeper/cloudtrail-stopped), [IAM persistence](/docs/deeper/iam-persistence), [metadata credential theft](/docs/deeper/metadata-credentials) | 5 to 8 rules |

Add one [honeytoken](/docs/deeper/honeytokens) per log family as well. Each one is a rule with close to zero false positives, and it tells you on day one whether the alert reaches a human.

## Tiering a large rule set

At a few hundred rules, you'll need to know who owns each one and what happens when it fires. The [rule packs](/docs/packs) page covers taking rules from SigmaHQ, and [managing rule packs](/docs/packs/managing#status-lifecycle) covers status promotion and `CODEOWNERS`. This section adds the tier, which decides where an alert goes.

| Tier | Status | Level | Where it goes | Review |
| --- | --- | --- | --- | --- |
| 1 | `stable` | `high`, `critical` | Pages on-call | Every true positive and every false positive |
| 2 | `test` or `stable` | `medium` | Triage queue, same day | Monthly volume check |
| 3 | `test` | `low` | Risk score and investigation context, no alert | Quarterly |
| Shadow | `experimental` | any | Recorded without paging | Until promotion or retirement |

Write the owner and tier into the rule as custom attributes, so a pipeline can route on them and a report can count them. pySigma keeps unknown top-level keys as `custom_attributes`.

```yaml [rules/local/entra-admin-role-added.yml]
status: stable
level: high
owner: identity-detection
tier: 1
```

You should retire rules on evidence, as a rule pack only grows otherwise. Check this table every quarter against your closing reasons.

| Signal over 90 days | Action |
| --- | --- |
| Zero matches and the log source is healthy | Keep if the attack test passes, as a quiet rule is fine |
| Zero matches and the log source is missing | Mark `unsupported`, then fix the log or remove the rule |
| Over 95% false positives after two tuning rounds | Move to tier 3, or to a scheduled hunt |
| Replaced by a broader rule | Mark `deprecated` and name the replacement in `related` |
| Owner left, unclaimed after 30 days | Remove it from the deployed set |

## CTI intake

Most threat reports should change nothing in your repository. You should still score each technique in a report, as the score is what you show when someone asks why the SIEM missed something a vendor blogged about.

<Flow title="From a threat report to a deployed rule" :steps="[
  { label: 'CTI report', sub: 'vendor or internal', icon: 'book' },
  { label: 'Intake score', sub: 'relevance, logs, pyramid', icon: 'filter', via: 'triage' },
  { label: 'Rule or hunt', sub: 'or filter change', icon: 'rule', via: 'decide', accent: true },
  { label: 'CI', sub: 'recorded attack events', icon: 'ci', via: 'pull request' },
  { label: 'SIEM', sub: 'shadow, then paging', icon: 'target', via: 'deploy' },
]" />

Score each technique on three questions, from 0 to 2.

| Question | 0 | 1 | 2 |
| --- | --- | --- | --- |
| Relevance: does it target your estate? | Platform you don't run | Platform you run, other sector | Your platform, your sector or a supplier |
| Observability: can your logs see it? See [coverage](/docs/principles/collection#techniques-your-logs-can-observe) | No log source | Log exists, field missing or unparsed | Field parsed and searchable |
| Durability: what level is it on the [Pyramid of Pain](/docs/principles/behaviour#the-pyramid)? | Hash, IP or domain | Tool or artifact | Technique |

Then route the report with the decision table. Indicators of compromise (IOCs) go to a lookup with an expiry date, which the [Pyramid of Pain](/docs/principles/behaviour) page argues for.

| Relevance | Observability | Durability | Outcome |
| --- | --- | --- | --- |
| 0 | any | any | Nothing. File the report |
| 1 or 2 | 0 | any | Log gap ticket for the platform team |
| 1 or 2 | 1 or 2 | 0 | IOC lookup with a 30-day expiry, plus a 90-day retro hunt |
| 1 | 1 or 2 | 1 or 2 | Hunt once, write a rule if the hunt finds benign noise you can filter |
| 2 | 2 | 1 or 2 | Rule, starting in shadow |
| any | 2 | 2 | Check existing rules first. A filter that excludes the attacker's path is a filter bug |

The last row catches more than you'd expect. A report describing `rundll32.exe` loading `comsvcs.dll` against LSASS often needs no new rule, as an existing LSASS access rule already matches it. The work is checking that no filter in `filters/` excludes the parent process or path the report shows.

Score the technique, not the report. A 40-page vendor report on one intrusion set usually yields one or two techniques at relevance 2, and those are the only ones that should reach a pull request.

## Testing on recorded attacks

A rule tested only against events you typed proves the rule matches your guess. Record real attacks in a lab instead and keep the recordings as true positives next to the rule. [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests give you one run per technique, [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) has about 200 Windows recordings, and the [Labs section](/docs/advanced) will publish recordings for the pages in this site.

```text
tests/
  recorded/
    T1003.001/
      atomic-comsvcs-minidump.evtx    lab run, Sysmon and Security
      expected.txt                    rule ids that must fire
  benign/windows.jsonl
```

`sigma match` reads EVTX and works out the log source from the channel and event ID, so a recording needs no conversion.

```bash
sigma match -q --filter filters/ -e tests/recorded/T1003.001/atomic-comsvcs-minidump.evtx rules/
```

Fail the pull request when a rule in `expected.txt` stops matching its recording. [Testing in CI](/docs/ci#true-positives) has the workflow and the benign half, so copy it from there.

### Atomics in production

A recording proves the rule matches. It doesn't prove that today's agents, parsers and SIEM still deliver the alert. Scheduled Atomic Red Team runs on canary hosts in the estate test the whole path, and they're about as closed-loop as testing gets.

<Flow title="Scheduled atomic test loop" :steps="[
  { label: 'Schedule', sub: 'nightly, per canary host', icon: 'clock' },
  { label: 'Run atomic', sub: 'Invoke-AtomicTest, then cleanup', icon: 'test', via: 'scheduler' },
  { label: 'Check alert', sub: 'expected rule within 30 minutes', icon: 'hunt', via: 'SIEM search' },
  { label: 'Ticket', sub: 'technique, host, quiet rule', icon: 'rule', via: 'on a miss', accent: true },
]" />

Keep the expectations in the repository next to the rules, so a renamed rule breaks the loop in review instead of at 2am.

```yaml [tests/atomics.yml]
- technique: T1003.001
  test: 2536dee2-12fb-459a-8c37-971844fa73be   # Dump LSASS.exe Memory using comsvcs.dll
  hosts: [canary-win-01]
  expect: [a49fa4d5-11db-418c-8473-1e014a8dd462]  # Lsass Memory Dump via Comsvcs DLL
  within: 30m
```

The runner calls `Invoke-AtomicTest T1003.001 -TestGuids <test>` on each host, searches the SIEM for the expected rule IDs, and opens a ticket for each miss. A miss is a log health failure or a rule bug. Record the run, add it to `tests/recorded/`, and the [CI attack check](/docs/ci#attack-check) stops the same miss coming back. The [Labs](/docs/advanced) pages chain techniques into full intrusions to rehearse once single atomics pass.

## Numbers to report

Report numbers a responder or a platform owner can act on. Each one below comes from the dashboard, the atomic loop or the closing reason.

| Metric | Source |
| --- | --- |
| Log coverage | Expected hosts and sources reporting, from the log health dashboard |
| Efficacy | Scheduled atomics whose expected rule fired |
| False positive rate | Alerts closed as false positive, per rule over 90 days |
| Mean time to respond | Alert created to first analyst action |
| Mean time to resolve | Alert created to alert closed |

Don't report an ATT&CK coverage percentage. It counts tags, rewards whoever writes the most rules, and says nothing about whether one of them fires. [Measure proven coverage](/docs/principles/measure) shows what to count instead.

For leadership, add one list to the table, the techniques you can prove you catch against the ones you only hope you catch, rerun weekly with the trend. [Measuring efficacy](/docs/principles/measure) shows how to build it.

## Models and agents

Models now draft rules, summarise alerts and read reports faster than you can. They also invent field names and write confident triage notes about events they haven't seen. The [Sigma case](/docs/why#model-written-rules) shows a model-written rule that converts without an error and matches nothing.

| Task | Use a model | Keep a human on it |
| --- | --- | --- |
| Draft a Sigma rule from a report | Yes, with your field list and three example events in the prompt | Review, and require the attack test to pass |
| Extract techniques from a CTI report | Yes, as the first pass of intake scoring | Relevance scoring, which needs knowledge of your estate |
| Summarise an alert for triage | Yes, with links to the raw events | Closing the alert |
| Write filters | Draft only | Every merge to `filters/`, as a wrong exclusion blinds a rule without an error |
| Decide containment | No | A responder, every time |

Give the model the same CI gate as a person. A model-written rule that passes `sigma check` and its recorded attack is as good as a human one, and one that fails is a draft.

### Owning efficacy

A model triaging alerts reads only the alerts that fire. It can't see a rule that stopped matching after a parser change, so a quiet queue looks like a quiet week to it. Name one person per rule, in the rule's `owner` attribute, who decides whether the rule counts as coverage. Their evidence is the [atomic loop](#atomics-in-production) and [source health](/docs/principles/source-health), and [ownership](/docs/principles/ownership) covers the hand-over when they leave.

### Exclusion governance

A filter merged to stop a noisy rule can blind it for good. Give every filter in `filters/` a reason, an owner and a review date, and fail CI when the date passes, as [filter files](/docs/pipelines/filters#silence-a-rule-until-a-date) shows. [Tuning with a paper trail](/docs/principles/tuning) covers the review.

## Routing and scoring

Tier 3 rules feed risk scores instead of alerts. [Scoring and routing](/docs/operating-model/scoring) covers how per-entity scores and thresholds turn those matches into one alert per user or host.

## References

- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [Red Canary: 2026 Threat Detection Report](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/)
- [SpecterOps: Detection Spectrum](https://specterops.io/blog/2020/02/21/detection-spectrum/)
- [SpecterOps: Detection in Depth](https://specterops.io/blog/2020/05/08/detection-in-depth/)
- [MITRE ATT&CK: STIX data with data components](https://github.com/mitre/cti/tree/master/enterprise-attack)
- [Detection Engineering Weekly](https://substack.com/@detectionengineering)
- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Samir Bousseaden: EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
