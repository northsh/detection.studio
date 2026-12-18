---
icon: elastic
title: Elastic
description: When to use ES|QL, EQL or Lucene, and how each one handles case.
---

Elastic Security accepts detection rules in more than one query language, so a Sigma rule can be converted to whichever one fits the job. Most teams meet this choice the first time they convert a rule and see three different outputs for the same logic. The choice matters more than it looks, because the three languages disagree about case.

## ES|QL, EQL and Lucene

The example below converts the certutil download rule from the first rule guide to ES|QL, EQL and Lucene, all with the `ecs_windows` [pipeline](/docs/pipelines), so you can compare them side by side.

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

The three outputs look alike, but they do not behave alike. Sigma promises that `contains` ignores case, and only some of the Elastic languages keep that promise.

| Language | Use it for | Case-insensitive `contains` |
|---|---|---|
| ES\|QL | Stats, hunting, rare values | No. `like` is case-sensitive. |
| EQL | Sequences (`sequence by host.id`) | Yes. The backend emits `like~`. |
| Lucene / KQL | Discover, dashboards, simple rules | Depends on the field's mapping. |

> [!DANGER] ES|QL output is case-sensitive
> Sigma's `contains` ignores case, but the ES|QL output uses `like`, which does not. The [ES|QL docs](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/operators#esql-like) say so directly: `LIKE` and `RLIKE` match the exact string indexed. A command line written as `CERTUTIL -URLCACHE` would therefore not match.

You can normalise the field in the query with `TO_LOWER(process.command_line)` and compare against lowercase patterns, or use EQL for rules that depend mostly on string matching. Elastic's own ES|QL content takes the first route.

> [!FIELD] Elastic detection-rules, 2026
> In December 2026, 87 rule files in [elastic/detection-rules](https://github.com/elastic/detection-rules) call `TO_LOWER` before they compare strings, for example `EVAL cmdline_lower = TO_LOWER(process.command_line)`. If the people who build ES|QL lowercase by hand, a converted rule needs the same step.

## Converted rule tips

A converted rule is a starting point, and a few defaults in the Elastic backend need attention before the rule goes into production.

The default ES|QL conversion begins with `from *`, which searches every index. That makes the rule slower than it needs to be and lets it match data it was never written for. The [Elastic Agent](/docs/elastic/agent) page lists the common data streams and shows a pipeline that sets them for every rule.

In Elastic, `event.code` is stored as a string, so the pipeline writes `event.code=="4625"` with quotes. Keep the quotes when you edit a query by hand, because ES|QL rejects a comparison between a keyword field and a number.

> [!WARNING] Backslashes in LIKE patterns
> In ES|QL, backslash escapes `*` and `?` inside a `LIKE` pattern, and it is also the escape character of the string literal. A literal backslash in a Windows path therefore needs `\\\\` in a normal string. Elastic's docs suggest triple-quoted strings (`"""C:\\Windows*"""`) to cut the escaping in half, which matters when you hand-edit a path the converter wrote.

Rule exports in the `siem_rule` format default to a 5 minute interval with 1 minute of extra lookback. If your events reach Elastic later than that, the rule runs before they arrive and never sees them, so increase the lookback to cover the delay.

Sequences are the main reason to choose EQL. A pattern such as several failed logons followed by a success takes three lines of EQL, while the same pattern is hard to express in the other languages.

## Rule types

Elastic Security has several rule types, and each one is built around a different question. Choose the type before you write the query, because a query that suits one type often cannot be moved to another.

| You want to find | Rule type |
|---|---|
| A known value or pattern | Custom query |
| Events in order, or an expected event that never comes | EQL |
| Counts or computed values before alerting | ES\|QL |
| A burst of volume | Threshold |
| A value seen for the first time | New terms |

## Lessons from Elastic's rules

Elastic publishes its prebuilt detection rules in the [elastic/detection-rules](https://github.com/elastic/detection-rules) repository. They are written by people who know the platform's edge cases, so the patterns they repeat are a good guide for your own rules.

Elastic's prebuilt rules schedule on ingest time. Almost all of them set `timestamp_override = "event.ingested"`, and most look back 9 minutes, so a rule searches by the time an event reached Elastic rather than the time it happened. The [Splunk late events](/docs/splunk/late-events) page explains why that closes a gap.

ES|QL rules should keep the `_id` field. Elastic deduplicates alerts by `_id`, so a query that removes it with `KEEP` or `DROP` can raise two alerts for the same event.

In EQL, use the case-insensitive operators when you write string comparisons by hand. The `:` operator compares strings without case, and `in~`, `like~` and `regex~` do the same for lists, wildcards and regular expressions.

In KQL, keyword fields compare with case, so a single value only matches one spelling. Elastic's rules work around this by listing the common spellings, as in `process.name:(CMD.EXE or Cmd.exe or cmd.exe)` from [Svchost spawning Cmd](https://github.com/elastic/detection-rules/blob/main/rules/windows/execution_command_shell_started_by_svchost.toml).

> [!TIP] Suppress, do not except
> When a rule is noisy, prefer [alert suppression](https://www.elastic.co/docs/solutions/security/detect-and-alert/alert-suppression) to exceptions. An exception stops the alert from being created at all, so nobody sees the activity. Suppression keeps the first alert and folds the repeats into it.

The EQL sequence below is the failed logon pattern mentioned earlier. It groups events by user and fires when five failures are followed by a success within ten minutes.

```text [EQL: failed logons, then a success]
sequence by user.name with maxspan=10m
  [authentication where event.outcome == "failure"] with runs=5
  [authentication where event.outcome == "success"]
```

Sequences also catch attacks whose strings you cannot predict, because they key on behaviour instead.

> [!FIELD] Elastic, 2021
> The day after Log4Shell went public, Elastic created [Potential Java Service Exploitation via Suspicious Child Process](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/execution_suspicious_java_netcon_childproc.toml) (10 December 2021). Today it is an EQL sequence by `host.id` with `maxspan=5s`: a Java process accepts an inbound connection, then spawns a shell, `curl` or `wget`. However the attacker [obfuscated](/docs/deeper/obfuscation) the `${jndi:` string, the exploited process still had to start something. The [Elastic Security Labs write-up](https://www.elastic.co/security-labs/detecting-log4j2-with-elastic-security) describes the approach.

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
- [Elastic Security Labs: Detecting Log4j2 with Elastic Security](https://www.elastic.co/security-labs/detecting-log4j2-with-elastic-security)
- [Elastic rule: Potential Java Service Exploitation via Suspicious Child Process](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/execution_suspicious_java_netcon_childproc.toml)
