---
icon: elastic
title: Elastic
description: Elastic offers several query languages for detection rules, and each one handles strings and case differently. This page shows which language suits which job and how to avoid the case trap in ES|QL.
---

## The same rule in three languages

Elastic Security accepts detection rules written in more than one query language, so a Sigma rule can be converted to whichever one fits the job. Most teams meet this choice the first time they convert a rule and see three different outputs for the same logic. The example below converts the certutil download rule from the first rule guide to ES|QL, EQL and Lucene, all with the `ecs_windows` pipeline, so you can compare them side by side.

```sigma live targets="esql@ecs_windows,eql@ecs_windows,lucene@ecs_windows"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
```

The three outputs look alike, but they do not behave alike. Sigma promises that `contains` ignores case, and only some of the Elastic languages keep that promise. The table shows what each language is good at and whether a converted `contains` still ignores case.

| Language | Use it for | Case-insensitive `contains` |
|---|---|---|
| ES\|QL | Stats, hunting, rare values | No. `like` is case-sensitive. |
| EQL | Sequences (`sequence by host.id`) | Yes. The backend emits `like~`. |
| Lucene / KQL | Discover, dashboards, simple rules | Depends on the field's mapping. |

> [!DANGER] ES|QL output is case-sensitive
> Sigma's `contains` ignores case, but the ES|QL output uses `like`, which does not. A command line written as `CERTUTIL -URLCACHE` would therefore not match. You can normalise the field in the query with `TO_LOWER(process.command_line)`, or you can use EQL for rules that depend mostly on string matching.

## Practical advice for converted rules

A converted rule is a starting point, and a few defaults in the Elastic backend need attention before the rule goes into production. These are the ones that cause the most trouble for people who deploy Sigma rules to Elastic.

The default ES|QL conversion begins with `from *`, which searches every index. That makes the rule slower than it needs to be and lets it match data it was never written for. Name the data streams that hold the events instead. The [Elastic Agent](/docs/elastic/agent) page lists the common streams and shows a pipeline that sets them for every rule.

In Elastic, `event.code` is stored as a string, so the pipeline writes `event.code=="4625"` with quotes. Keep the quotes when you edit a query by hand, because ES|QL rejects a comparison between a keyword field and a number.

Rule exports in the `siem_rule` format default to a 5 minute interval with 1 minute of extra lookback. If your events reach Elastic later than that, the rule runs before they arrive and never sees them, so increase the lookback to cover the delay.

Sequences are the main reason to choose EQL. A pattern such as several failed logons followed by a success takes three lines of EQL, while the same pattern is hard to express in the other languages.

## Choosing the rule type

Elastic Security has several rule types, and each one is built around a different question. Choosing the type before you write the query saves rework, because a query that suits one type often cannot be moved to another. Match what you want to find with the rule type in the table.

| You want to find | Rule type |
|---|---|
| A known value or pattern | Custom query |
| Events in order, or an expected event that never comes | EQL |
| Counts or computed values before alerting | ES\|QL |
| A burst of volume | Threshold |
| A value seen for the first time | New terms |

## Tips from Elastic's own rules

Elastic publishes its prebuilt detection rules in the [elastic/detection-rules](https://github.com/elastic/detection-rules) repository. They are written by people who know the platform's edge cases, so the patterns they repeat are a good guide for your own rules.

Elastic's prebuilt rules schedule on ingest time. They set `timestamp_override = "event.ingested"` with a 9 minute look-back, which means a rule searches by the time an event reached Elastic rather than the time it happened. A late event is then searched in the first run after it arrives, the same approach described on the [Splunk late events](/docs/splunk/late-events) page.

ES|QL rules should keep the `_id` field. Elastic deduplicates alerts by `_id`, so a query that removes it with `KEEP` or `DROP` can raise two alerts for the same event.

In EQL, use the case-insensitive operators when you write string comparisons by hand. The `:` operator compares strings without case, and `in~`, `like~` and `regex~` do the same for lists, wildcards and regular expressions.

In KQL, keyword fields compare with case, so a single value only matches one spelling. Elastic's rules work around this by listing the common spellings, as in `process.name:(CMD.EXE or Cmd.exe or cmd.exe)`.

When a rule is noisy, prefer suppression to exceptions. An exception stops the alert from being created at all, so nobody sees the activity. Suppression keeps the first alert and folds the repeats into it, so the analyst still sees that the activity happened without receiving one alert per event.

The EQL sequence below is the failed logon pattern mentioned earlier. It groups events by user and fires when five failures are followed by a success within ten minutes.

```text [EQL: failed logons, then a success]
sequence by user.name with maxspan=10m
  [authentication where event.outcome == "failure"] with runs=5
  [authentication where event.outcome == "success"]
```

## References

- [ES|QL: LIKE](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/operators#esql-like)
- [EQL syntax](https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax)
- [Elastic Security: Create a detection rule](https://www.elastic.co/docs/solutions/security/detect-and-alert/create-detection-rule)
- [pySigma Elasticsearch backend](https://github.com/SigmaHQ/pySigma-backend-elasticsearch)
- [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs)
- [Elastic: Choose the right rule type](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/choose-the-right-rule-type.md)
- [Elastic: ES|QL rules](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/esql.md)
- [Elastic: Alert suppression](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/alert-suppression.md)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
