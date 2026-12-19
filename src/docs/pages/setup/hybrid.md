---
icon: database
title: Hybrid SIEMs
description: Keep field mappings, ingestion lag, exclusions and deployed rules in check on Sentinel, Splunk or Elastic, with scheduled tests per rule.
---

In a hybrid setup you run the SIEM and write most of the rules, and some sources arrive through vendor connectors or content packs you don't control. The SIEM stores and searches whatever arrives. It won't tell you that a connector update renamed a field, that a source now arrives 40 minutes late, or that last month's exclusion now covers a whole subnet.

> [!TIP] Do this
> 1. Keep field mappings in a [pipeline](/docs/pipelines) in Git, and check each rule's fields against today's events.
> 2. Measure lag per source and size each rule's look-back to cover it.
> 3. Keep exclusions in [filter files](/docs/pipelines/filters) with an owner and a review date.
> 4. Diff the deployed rules against the repository every night.
> 5. Run every rule's tests on a schedule, and alert on a rule that stops matching.

## Four ways rules break

| Failure | Typical cause | Check |
| --- | --- | --- |
| Field mapping | A connector or parser update renames or drops a field | Share of events per source with each rule field populated, as [checking fields](/docs/principles/fields) shows |
| Ingestion lag | A queue backs up, a collector restarts, an API throttles | Ingest time minus event time per source, median and 95th percentile, as [late events](/docs/late-events) shows |
| Exclusions | A false positive fix matches more than intended | Every filter has a reason, an owner and a review date, as [tuning](/docs/principles/tuning) shows |
| Rule drift | A console edit that skips Git, or a content pack update overwrites a rule | A nightly diff of deployed rules against `main` |

Each failure removes coverage without an error, and an analyst triaging alerts sees a quiet queue.

## Scheduled tests per rule

Every rule ships with a true positive that must fire and a benign event that must not, as [testing with real data](/docs/principles/testing) describes. [CI](/docs/ci) runs them on every merge. That proves the logic, and a parser change in production can still break the rule a week later.

So rerun the true positives in production on a schedule. Run the matching [atomic test on a canary host](/docs/operating-model#atomics-in-production), wait for the rule's look-back plus the source's measured lag, and open a ticket for each rule that stayed quiet.

## Source health checks

Baseline hourly volume and lag for every source, and treat a drop in volume, a jump in lag or an empty rule field as an alert of its own. [Source health](/docs/principles/source-health) covers the baselines, and [silent hosts](/docs/deeper/silent-hosts#hosts-that-stopped-sending) has the query for hosts that stopped sending.

## Guides per SIEM

| SIEM | Guide |
| --- | --- |
| Microsoft Sentinel | [Pipelines, analytics rules and suppression](/docs/sentinel) |
| Splunk | [SPL, saved searches and tuning](/docs/splunk) |
| Elastic | [ES\|QL, Lucene, EQL and rule import](/docs/elastic) |

## References

- [SigmaHQ: Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
