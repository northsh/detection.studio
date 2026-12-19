# Operating model

> Run a detection programme in order, tier a large rule set, route threat reports, give every rule an owner, and decide where models fit.

Source: https://detection.studio/docs/operating-model

Run a new detection programme in this order, so each week adds a log, a rule or a test you can point to.

> [!TIP] Do this
> 1. Put log coverage, parsing and lag on a dashboard first, as [source health](https://detection.studio/docs/principles/source-health) shows.
> 2. Keep rules in Git, gate every merge in [CI](https://detection.studio/docs/ci), and [test](https://detection.studio/docs/principles/testing) each rule against a recorded attack before it pages anyone.
> 3. Onboard identity, then endpoint detection and response (EDR), then cloud control plane logs, with about 25 tested rules across them.
> 4. Give every rule an `owner`, a `tier`, a status and a level, and retire rules on evidence.
> 5. Route every CTI report to a rule, a hunt, a filter change, a log gap ticket or nothing, and write the decision down.
> 6. Let models draft and triage, and have the rule's owner sign off coverage.

Make the closing reason a required dropdown on every alert, with true positive, benign true positive, false positive and duplicate. Tiering and retirement read it.

## The first 90 days

Onboard three log families and prove each with a rule that fires. An unqueried log hides its [parsing bugs](https://detection.studio/docs/principles/source-health) until an incident finds them.

| Weeks | Logs | Rules | Loop |
| --- | --- | --- | --- |
| 1 to 4 | Identity provider sign-ins and admin audit (Entra ID, Okta), Active Directory security events | 8 to 10 identity rules | Repository, CI and one triage queue |
| 5 to 8 | EDR process, network and file events on every host | 10 to 12 endpoint rules | Attack events per rule in CI, a weekly review of the noisiest rules |
| 9 to 12 | Cloud control plane (CloudTrail, Azure Activity, GCP Audit) | 5 to 8 cloud rules | Shadow mode for new rules, scheduled tests on canary hosts |

Identity goes first because most intrusions start with a stolen session or a phished login. Firewall, proxy and DNS logs wait until week 13, as EDR already records which process opened each connection.

### Rules for the first 25

Pick rules a responder can act on in minutes. Take each from SigmaHQ and [vet it](https://detection.studio/docs/packs#vet-a-third-party-rule) first.

| Log | Behaviours to alert on | Rules |
| --- | --- | --- |
| Identity | [MFA fatigue](https://detection.studio/docs/deeper/mfa-fatigue), [device code phishing](https://detection.studio/docs/deeper/device-code-phishing), [OAuth consent grants](https://detection.studio/docs/deeper/oauth-consent), new admin role assignment, [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting) | 5 to 6 |
| Endpoint | [LSASS access](https://detection.studio/docs/principles/behaviour), [encoded PowerShell](https://detection.studio/docs/deeper/encoded), [Office child processes](https://detection.studio/docs/deeper/office-child-processes), [LOLBin downloads](https://detection.studio/docs/deeper/lolbin-downloads), [Defender tampering](https://detection.studio/docs/deeper/defender-tampering), [log clearing](https://detection.studio/docs/deeper/log-tampering) | 10 to 12 |
| Cloud | [CloudTrail stopped](https://detection.studio/docs/deeper/cloudtrail-stopped), [IAM persistence](https://detection.studio/docs/deeper/iam-persistence), [metadata credential theft](https://detection.studio/docs/deeper/metadata-credentials) | 5 to 8 |

Add one [honeytoken](https://detection.studio/docs/deeper/honeytokens) per log family. It has close to zero false positives and proves on day one that an alert reaches a person.

## Tiering a large rule set

Write the owner and tier into the rule. `author` often names SigmaHQ or someone who has left, so ownership needs its own key. pySigma keeps unknown keys as custom attributes, which a [pipeline](https://detection.studio/docs/pipelines#settings-per-rule) can route on.

```yaml [rules/identity/entra-admin-role-added.yml]
title: Entra ID admin role assigned outside PIM
author: Contoso detection engineering
owner: identity-detection
tier: 1
status: stable
level: high
```

Fail CI when a rule has no owner, and add a `CODEOWNERS` entry per folder as [managing rule packs](https://detection.studio/docs/packs/managing#ownership-and-review) sets up.

```bash
grep -rL --include='*.yml' '^owner:' rules/
```

The tier decides where an alert goes.

| Tier | Status | Level | Destination | Review |
| --- | --- | --- | --- | --- |
| 1 | `stable` | `high`, `critical` | Pages on-call | Every true and false positive |
| 2 | `test` or `stable` | `medium` | Triage queue, same day | Monthly volume check |
| 3 | `test` | `low` | Risk score only, no alert ([scoring](https://detection.studio/docs/operating-model/scoring)) | Quarterly |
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

Most threat reports should change nothing in the repository, but score each technique so you can show why. [Attackers](https://detection.studio/docs/principles/attackers) covers pulling techniques out of a report and scores a worked example.

<Flow title="From a threat report to a deployed rule" :steps="[
  { label: 'CTI report', sub: 'vendor or internal', icon: 'book' },
  { label: 'Intake score', sub: 'relevance, logs, pyramid', icon: 'filter', via: 'triage' },
  { label: 'Rule or hunt', sub: 'or filter change', icon: 'rule', via: 'decide', accent: true },
  { label: 'CI', sub: 'recorded attack events', icon: 'ci', via: 'pull request' },
  { label: 'SIEM', sub: 'shadow, then paging', icon: 'target', via: 'deploy' },
]" />

Score each technique from 0 to 2 on three questions.

| Question | 0 | 1 | 2 |
| --- | --- | --- | --- |
| Relevance to your estate | Platform you don't run | Platform you run, other sector | Your platform, your sector or a supplier |
| Observability in your [logs](https://detection.studio/docs/principles/collection#techniques-your-logs-can-observe) | No log source | Log exists, field missing or unparsed | Field parsed and searchable |
| Durability on the [Pyramid of Pain](https://detection.studio/docs/principles/behaviour#the-pyramid) | Hash, IP or domain | Tool or artifact | Technique |

Then route it.

| Relevance | Observability | Durability | Outcome |
| --- | --- | --- | --- |
| 0 | any | any | Nothing. File the report |
| 1 or 2 | 0 | any | Log gap ticket for the platform team |
| 1 or 2 | 1 or 2 | 0 | Indicator of compromise (IOC) lookup with a 30-day expiry, plus a 90-day retro hunt |
| 1 | 1 or 2 | 1 or 2 | Hunt once, and write a rule if the hunt finds benign noise you can filter |
| 2 | 2 | 1 or 2 | Rule, starting in shadow |
| any | 2 | 2 | Check existing rules first. A filter that excludes the attacker's path is a filter bug |

The last row catches more than you'd expect. A report of `rundll32.exe` loading `comsvcs.dll` against LSASS rarely needs a new rule, but a file in `filters/` may exclude the parent process or path it shows.

## Models and agents

Models draft rules and summarise alerts fast, and they invent field names. The [model-written rule](https://detection.studio/docs/why#model-written-rules) converts without an error and matches nothing.

| Task | Use a model | Keep a person on it |
| --- | --- | --- |
| Draft a Sigma rule from a report | Yes, with your field list and three example events in the prompt | Review, and require the attack test to pass |
| Extract techniques from a CTI report | Yes, as the first pass of intake scoring | Relevance scoring |
| Summarise an alert for triage | Yes, with links to the raw events | Closing the alert |
| Write filters | Draft only | Every merge to `filters/`, as a wrong exclusion blinds a rule without an error |
| Decide containment | No | A responder, every time |

A model-written rule gets the same CI gate as a person's, `sigma check` plus its recorded attack.

### Owning efficacy

A model triaging alerts reads only the alerts that fire, so a rule that stopped matching after a parser change looks like a quiet week. The person in the rule's `owner` key signs it off as coverage when it fires on the recorded attack, stays quiet on a normal week and reads a [healthy source](https://detection.studio/docs/principles/source-health). Send them every miss from the [weekly test run](https://detection.studio/docs/principles/testing), and count the technique as lost until they fix it.

On a [managed platform](https://detection.studio/docs/setup#managed-platform) the owner also tests the vendor detections the team relies on. On a [self-built pipeline](https://detection.studio/docs/setup#roll-your-own) they also watch every stage from collector to alert.

Every filter carries a reason, an owner and a review date, as [filter files](https://detection.studio/docs/pipelines/filters#silence-a-rule-until-a-date) shows. Rules stay in Sigma, so the SIEM is a [conversion target](https://detection.studio/docs/why) you can swap.

## References

- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [SpecterOps: Detection Spectrum](https://specterops.io/blog/2020/02/21/detection-spectrum/)
- [SpecterOps: Detection in Depth](https://specterops.io/blog/2020/05/08/detection-in-depth/)
- [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
