---
icon: elastic
title: Elastic
description: Elastic offers several query languages. Choose one for the job, and check how each one handles case.
---

## Same rule, three languages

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

| Language | Use it for | Case-insensitive `contains` |
|---|---|---|
| ES\|QL | Stats, hunting, rare values | No. `like` is case-sensitive. |
| EQL | Sequences (`sequence by host.id`) | Yes. The backend emits `like~`. |
| Lucene / KQL | Discover, dashboards, simple rules | Depends on the field's mapping. |

> [!DANGER] ES|QL output is case-sensitive
> Sigma's `contains` ignores case, but the ES|QL output uses `like`, which does not. A command line written as `CERTUTIL -URLCACHE` would not match. Normalise in the query (`TO_LOWER(process.command_line)`) or prefer EQL for string-heavy rules.

## Opinions

- **Never ship `from *`.** The default ES|QL conversion searches every index. Name the data streams instead; the [Elastic Agent](/docs/elastic/agent) page lists them.
- **`event.code` is a string.** The pipeline writes `event.code=="4625"`, quoted. Keep the quotes when you hand-edit; ES|QL rejects a keyword compared to a number.
- **Rule exports need a lookback.** The `siem_rule` format defaults to a 5 minute interval with 1 minute of extra lookback. Increase the lookback if your events arrive late.
- **Use EQL for sequences.** A pattern such as failed logons followed by a success takes three lines of EQL and is hard to express in the other languages.

## Choose the rule type

| You want to find | Rule type |
|---|---|
| A known value or pattern | Custom query |
| Events in order, or an expected event that never comes | EQL |
| Counts or computed values before alerting | ES\|QL |
| A burst of volume | Threshold |
| A value seen for the first time | New terms |

## Tips from Elastic's own rules

- **Schedule on ingest time.** Elastic's prebuilt rules set `timestamp_override = "event.ingested"` with a 9 minute look-back. Late events are then searched when they arrive, as on the [Splunk late events](/docs/splunk/late-events) page.
- **Keep `_id` in ES\|QL rules.** Alerts are deduplicated by `_id`. A query that drops it with `KEEP` or `DROP` can alert twice on the same event.
- **Use the case-insensitive EQL operators.** `:` compares strings without case, and `in~`, `like~` and `regex~` do the same for lists, wildcards and regexes.
- **List the casings in KQL.** Keyword fields compare with case, so Elastic's rules write `process.name:(CMD.EXE or Cmd.exe or cmd.exe)`.
- **Prefer suppression to exceptions for noise.** An exception stops the alert from existing. Suppression keeps the first alert and folds the repeats into it.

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
