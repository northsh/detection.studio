# Detection as code

> Keep rules, filters and pipelines in Git with owners, tiers and review, plan the first 90 days, and route threat reports and model drafts through the same gate.

Source: https://detection.studio/docs/detection-as-code

If someone edits a rule in the SIEM console, how will the next person know why it changed or whether it still fires? A console edit skips your repository's history, review and tests.

Keep the rules alongside their exclusions and field mappings in a repository. Require a pull request for every change that goes into production.

> [!TIP] Page summary
> - Keep rules in Git, gate every merge in [CI](https://detection.studio/docs/detection-as-code/deployment), and [test](https://detection.studio/docs/testing) each rule against a recorded attack before it pages anyone.
> - Give every rule an `owner`, a `tier`, a status and a level, and retire rules on evidence.
> - Onboard identity, then endpoint detection and response (EDR), then cloud control plane logs, with about 25 tested rules across them.
> - Route every CTI report to a rule, a hunt, a filter change, a log gap ticket or nothing, and write the decision down.

Make the closing reason a required dropdown on every alert. Its values are true positive, benign true positive, false positive and duplicate. Tiering, retirement and [risk scoring](https://detection.studio/docs/scoring) all read it.

## Repository layout

As you review a pull request, the folder names should tell you what prompted the change. An upgrade replaces upstream rules. Tuning changes your own rules, while changes in your environment usually affect filters and pipelines.

```text
detections/
├── rules/
│   ├── upstream/          # SigmaHQ release, never edited by hand
│   └── local/             # your own rules and forks of upstream rules
├── filters/               # environment exclusions, one file per tool or team
├── pipelines/             # field mappings, scoping and the production gate
├── tests/
│   ├── attacks/           # <rule file name>.jsonl, every line must match
│   └── benign/            # one file per log source, no rule may match
├── scripts/               # check_filters.py, deprecation checks and similar
└── .github/
    └── CODEOWNERS         # who reviews which folder
```

Exclusions go in `filters/` and changed logic in a [fork](https://detection.studio/docs/detection-as-code/rule-packs#forking-an-upstream-rule), so an upgrade replaces one folder. [Testing and deployment](https://detection.studio/docs/detection-as-code/deployment) has the workflow for this layout, the same model as [Splunk](https://detection.studio/docs/splunk)'s [security_content](https://github.com/splunk/security_content) with its [attack_data](https://github.com/splunk/attack_data) recordings.

- [Managing rule packs](https://detection.studio/docs/detection-as-code/rule-packs): What goes in rules/upstream/, and how to upgrade it.

## Rule metadata

Give each new rule a fresh UUID in `id`. Once a filter, tuning note or ticket refers to that `id`, changing it breaks the connection. Keep it for the life of the rule.

Reserve `high` and `critical` in `level` for alerts that should wake someone up at night.

`author` often names SigmaHQ or someone who has left, so write the owner and tier into keys of their own. pySigma keeps unknown keys as custom attributes, which a [pipeline](https://detection.studio/docs/data-quality/field-mapping#settings-per-rule) can route on.

```yaml [rules/identity/entra-admin-role-added.yml]
title: Entra ID admin role assigned outside PIM
author: Contoso detection engineering
owner: identity-detection
tier: 1
status: stable
level: high
```

Most of a detection's documentation fits inside the rule. Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) asks for nine sections per detection. The goal goes in `description`, the categorisation in `tags`, known benign causes in `falsepositives` and validation in test events. Blind spots and response steps have no field, so keep them in a markdown file next to the rule, where the analyst who gets paged can find them, as [Scoring rules](https://detection.studio/docs/behaviour#scoring-rules) shows for a rule that pages someone.

## Ownership and review

Every rule needs an owner who answers when it misfires, and every change needs a reviewer who didn't write it. A `CODEOWNERS` file assigns reviewers by folder, so the detection team owns `rules/local/` and the platform team owns `pipelines/`. Fail CI when a rule has no owner.

```bash
grep -rL --include='*.yml' '^owner:' rules/
```

> [!WARNING] Filters need a second reviewer
> Changes to `filters/` should need a second detection engineer. A careless exclusion blinds a rule without raising an error, so the rule goes quiet and looks well tuned.

Filter an ATT&CK heat map by status and level so shadow rules don't count as coverage, as [counting rules with sigma analyze](https://detection.studio/docs/coverage/scoping#counting-rules-with-sigma-analyze) shows.

## Tiering a large rule set

The tier decides where an alert goes.

| Tier | Status | Level | Destination | Review |
| --- | --- | --- | --- | --- |
| 1 | `stable` | `high`, `critical` | Pages on-call | Every true and false positive |
| 2 | `test` or `stable` | `medium` | Triage queue, same day | Monthly volume check |
| 3 | `test` | `low` | Risk score only ([scoring](https://detection.studio/docs/scoring)) | Quarterly |
| Shadow | `experimental` | any | Recorded without paging | Until promotion or retirement |

Retire rules quarterly on the closing reasons.

| Signal over 90 days | Action |
| --- | --- |
| Zero matches, log source healthy | Keep it if its attack test passes |
| Zero matches, log source missing | Mark `unsupported`, then fix the log or remove the rule |
| Over 95% false positives after two tuning rounds | Move to tier 3 or to a scheduled hunt |
| Replaced by a broader rule | Mark `deprecated` and name the replacement in `related` |
| Owner left, unclaimed after 30 days | Remove it from the deployed set |

## The first 90 days

<Flow title="Log families by week" :steps="[
  { label: 'Identity', kind: 'event', sub: 'weeks 1 to 4, Entra ID or Okta, AD', icon: 'okta' },
  { label: 'Endpoint', kind: 'event', sub: 'weeks 5 to 8, EDR events' },
  { label: 'Cloud audit', kind: 'event', sub: 'weeks 9 to 12, CloudTrail, Azure, GCP', icon: 'aws' },
  { label: 'Network', kind: 'event', sub: 'week 13 on, firewall, proxy, DNS' },
]" />

Onboard three log families and prove each with a rule that fires. An unqueried log hides its [parsing bugs](https://detection.studio/docs/data-quality/validation) until an incident finds them. Take each rule from SigmaHQ and [vet it](https://detection.studio/docs/detection-as-code/rule-packs#vet-a-third-party-rule) first.

| Weeks | Logs | Rules to start with | Loop |
| --- | --- | --- | --- |
| 1 to 4 | Entra ID or Okta sign-ins and admin audit, Active Directory security events | 5 to 6: [MFA fatigue](https://detection.studio/docs/deeper/mfa-fatigue), [device code phishing](https://detection.studio/docs/deeper/device-code-phishing), [OAuth consent grants](https://detection.studio/docs/deeper/oauth-consent), new admin role assignment, [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting) | Repository, CI and one triage queue |
| 5 to 8 | EDR process, network and file events on every host | 10 to 12: [LSASS access](https://detection.studio/docs/command-line-matching), [encoded PowerShell](https://detection.studio/docs/deeper/encoded), [Office child processes](https://detection.studio/docs/deeper/office-child-processes), [LOLBin downloads](https://detection.studio/docs/deeper/lolbin-downloads), [Defender tampering](https://detection.studio/docs/deeper/defender-tampering), [log clearing](https://detection.studio/docs/deeper/log-tampering) | Attack events per rule in CI, a weekly review of the noisiest rules |
| 9 to 12 | CloudTrail, Azure Activity, GCP Audit | 5 to 8: [CloudTrail stopped](https://detection.studio/docs/deeper/cloudtrail-stopped), [IAM persistence](https://detection.studio/docs/deeper/iam-persistence), [metadata credential theft](https://detection.studio/docs/deeper/metadata-credentials) | Shadow mode for new rules, scheduled tests on canary hosts |

Identity goes first because most intrusions start with a stolen session or a phished login. Firewall, proxy and DNS logs wait until week 13, as EDR already records which process on the host opened each connection. Add a [honeytoken](https://detection.studio/docs/deeper/honeytokens) per log family to prove on day one that an alert reaches a person.

## CTI intake

Most threat reports should change nothing in the repository. Score each technique from 0 to 2 on three questions to show why, as the worked example in [behavioural detection](https://detection.studio/docs/behaviour) does.

| Question | 0 | 1 | 2 |
| --- | --- | --- | --- |
| Relevance to your estate | Platform you don't run | Platform you run, other sector | Your platform, your sector or a supplier |
| Observability in your [logs](https://detection.studio/docs/coverage/scoping#techniques-your-logs-can-observe) | No log source | Log exists, field missing or unparsed | Field parsed and searchable |
| Durability on the [Pyramid of Pain](https://detection.studio/docs/behaviour#the-pyramid) | Hash, IP or domain | Tool or artifact | Technique |

Relevance, observability and durability together decide whether a technique becomes a rule, a hunt, a log ticket or nothing.

| Relevance | Observability | Durability | Outcome |
| --- | --- | --- | --- |
| 0 | any | any | Nothing. File the report |
| 1 or 2 | 0 | any | Log gap ticket for the platform team |
| 1 or 2 | 1 or 2 | 0 | Indicator of compromise (IOC) lookup with a 30-day expiry, plus a 90-day retro hunt |
| 1 or 2 | 1 | 1 or 2 | Fix the parsing for the missing field, then score the technique again |
| 1 | 2 | 1 or 2 | Hunt once, and write a rule if the hunt finds benign noise you can filter |
| 2 | 2 | 1 or 2 | Rule, starting in shadow |
| any | 2 | 2 | Check existing rules first. A filter that excludes the attacker's path is a filter bug |

Check your filters before you write a rule for a well-known technique. A report of `rundll32.exe` loading `comsvcs.dll` against LSASS rarely needs a new rule, but a file in `filters/` may exclude the parent process or path it shows.

## Models and agents

Models draft rules and summarise alerts fast, and they invent field names. The [model-written rule](https://detection.studio/docs/testing#model-written-rules) converts without an error and matches nothing, so it gets the same CI gate as a person's.

| Task | Use a model | Keep a person on it |
| --- | --- | --- |
| Draft a rule from a report | With your field list and three example events in the prompt | Review, and the attack test must pass |
| Extract techniques from a report | As the first pass of intake scoring | Relevance scoring |
| Summarise an alert | With links to the raw events | Closing the alert |
| Write filters | Draft only | Every merge to `filters/`, as a wrong exclusion blinds a rule without an error |
| Decide containment | No | A responder |

A model triaging alerts reads only the alerts that fire, so a rule that stopped matching after a parser change looks like a quiet week. The person in the rule's `owner` key signs it off as coverage when it fires on the recorded attack, stays quiet on a normal week and reads a healthy source. Send the owner every miss from the [weekly test run](https://detection.studio/docs/health#rerunning-every-week) and count the technique as lost until they fix it, including vendor detections on a [managed platform](https://detection.studio/docs/platforms#managed-platform) and every stage from collector to alert on a [self-built pipeline](https://detection.studio/docs/platforms#roll-your-own).

## References

- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [SpecterOps: Detection Spectrum](https://specterops.io/blog/2020/02/21/detection-spectrum/)
- [SpecterOps: Detection in Depth](https://specterops.io/blog/2020/05/08/detection-in-depth/)
- [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
- [Splunk security_content](https://github.com/splunk/security_content)
- [Elastic: Rolling your own Detections as Code with Elastic Security](https://www.elastic.co/blog/detections-as-code-elastic-security)
- [Elastic Security Labs: Detections as Code timeline and new features](https://www.elastic.co/security-labs/detection-as-code-timeline-and-new-features)
- [Detection Engineering Maturity Matrix (Kyle Bailey)](https://github.com/k-bailey/detection-engineering-maturity-matrix)
