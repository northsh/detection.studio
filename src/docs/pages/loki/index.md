---
icon: loki
title: Grafana Loki
description: Narrow every query with labels and line filters, or it scans everything.
badges: ["linux / process_creation"]
---

[Splunk](/docs/splunk) and Elastic index every word in a log line, so a search for a rare string can jump straight to the events that contain it. Loki works differently. It indexes only the labels attached to each stream, such as `job`, `host` and `env`, and it reads the lines inside the selected streams one by one.

A Sigma rule written with Splunk or Elastic in mind still converts and runs on Loki, but by default it scans every log line in the time range. Teams that bring Linux or application detections to Loki meet this as slow queries and heavy rule evaluation. The fix lies in how the query is shaped rather than in the rule logic.

## Default conversion cost

The rule below looks for `/dev/tcp/` in a command line, a common sign of a [Bash reverse shell](https://attack.mitre.org/techniques/T1059/004/). Convert it with no [pipeline](/docs/pipelines) and look at the query it produces.

```sigma live targets="loki"
title: Bash reverse shell
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: '/dev/tcp/'
  condition: selection
level: high
```

The converted query has three parts, and each one adds work. The backend does not know which streams hold process creation events, so it selects all of them, parses every line, and then runs a regular expression on the parsed field.

| Part | Cost |
|---|---|
| `{job=~".+"}` | Every stream. Nothing narrowed. |
| `\| logfmt` | Parses every line in those streams. |
| ``CommandLine=~`(?i).*/dev/tcp/.*` `` | A regex per parsed line. |

## Cheaper queries

Each of the steps below removes one of those costs. They apply to almost any converted rule, and the first one usually makes the biggest difference.

<Steps>

### Select streams

The stream selector is the only part of a LogQL query that uses the index, so it decides how much data the rest of the query has to read. Replace the catch-all selector with the labels your collection agent sets. Naming a single `job` label saves more work than any filter later in the query.

```logql [Before]
{job=~".+"} | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```
```logql [After]
{job="auditd", env="prod"} | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```

### Filter before parsing

Parsing is expensive, and most lines in a stream have nothing to do with the rule. The backend's `add_line_filters` option puts a line filter in front of the parser, so Loki drops most lines before it parses them. The option only does this for rules whose condition is a plain AND of conditions.

```logql
{job=~".+"} |~ `(?i).*/dev/tcp/.*` | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```

### Alert on a metric

A log query returns lines, but the Loki ruler only alerts on metric queries, which return numbers. To run the rule as an alert, wrap the log query in `count_over_time` and alert when the count is above zero. The pipeline below does this and groups the result by host, so each alert names the host where the match happened.

```sigma live targets="loki"
title: Bash reverse shell
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: '/dev/tcp/'
  condition: selection
level: high
```
```yaml pipeline focus="8"
name: Loki count over time
priority: 100
allowed_backends:
  - loki
postprocessing:
  - id: loki_count_over_time
    type: simple_template
    template: sum by (host) (count_over_time({query} [5m])) > 0
```

</Steps>

> [!WARNING] Labels are not fields
> It is tempting to make a slow rule faster by turning the field it searches into a label. Never promote a high-cardinality value such as `user`, `pid` or a command line to a label. Every distinct value creates a new stream, and the extra streams slow down every query.

Grafana's own documentation calls out this mistake, and Loki ships a tool to find it.

> [!FIELD] Grafana Loki docs, 2020
> Loki 1.6.0 added `logcli series --analyze-labels` to find exactly this mistake. The [label best practices](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/bp-labels.md) show it on a `requestId` label with 24,653 values across 24,979 streams, and advise keeping dynamic labels to tens of values. A process ID breaks that limit on a single busy host.

If a value is high-cardinality but you filter on it often, Loki 3.0 (April 2024) offers a middle path. [Structured metadata](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/structured-metadata.md) attaches values such as a process ID or a pod name to each line without creating streams, and a label filter can still match them without a parser.

## Where Loki fits

Loki works well for detection when the logs already arrive with good labels, because the stream selector can then do most of the narrowing. If everything arrives in one `job="syslog"` stream, every rule has to read all of it, and detection will be slow whatever you do to the query. In practice this makes Loki a good fit for Linux and application logs. For Windows event logs, a SIEM with field indexing is the better tool.

When you convert rules for deployment, prefer the `ruler` or `grafana_alerting` output formats. Both produce YAML that you can deploy as alert rules, rather than a bare query that you still have to wrap yourself.

## Query and alerting tips

Grafana's own [query best practices](https://github.com/grafana/loki/blob/main/docs/sources/query/bp-query.md) line up with the steps above, and they add a few points that matter once you run many rules.

Write each query in order of cost. Loki evaluates a query from left to right, so start with the narrowest stream selector, follow with plain line filters (`|=`), then regex filters (`|~`), and only then a parser.

```logql [Before: parse everything]
{job="sshd"} | logfmt | msg=~"Failed password.*"
```
```logql [After: filter first]
{job="sshd"} |= "Failed password" | logfmt
```

Search unbounded values with line filters rather than labels. Grafana's label guide notes that `{app="loki",level!="debug"}` has to load far more chunks than `{app="loki"} != "level=debug"`, because the `level` label splits one application into several small streams.

> [!WARNING] Plain line filters match case
> The `|=` filter is an exact, case-sensitive substring match, while Sigma's `contains` ignores case. That is why the backend writes `|~` with `(?i)` instead. If you hand-edit a rule into a faster `|=` filter, you take on the case risk yourself, so only do it for strings that a program writes in one fixed form, such as `Failed password` from `sshd`.

Set a `limit:` on each rule group, so one faulty rule cannot flood Alertmanager. If you use `add_line_filters`, note that OR'd line filters need Loki 3.0. The backend can write `|= "a" or "b"`, and older versions reject that syntax.

Grafana recommends Grafana-managed alert rules over rules in the Loki ruler. Grafana-managed rules can combine several data sources and handle the state where a query returns no data.

## Application logs and obfuscation

Application logs are where Loki is strongest, and they are also where attackers control the text. A line filter that looks for one literal string is easy to step around when the application itself rewrites the string before it acts on it.

> [!FIELD] Florian Roth, 2021
> During Log4Shell, Florian Roth's [log4shell-detector](https://github.com/Neo23x0/log4shell-detector) checked log files for the characters of `${jndi:ldap:` in order, with anything in between. His reasoning was that the string can be obfuscated in so many ways that no reasonable regular expression covers them all. A Loki rule for `|= "${jndi:"` misses `${${lower:j}ndi:` for the same reason.

On Loki, the practical answer is a regex line filter for the structure of the attack rather than its spelling, such as a `${` nested inside another `${`. [Command-line obfuscation](/docs/deeper/encoded#switches-with-many-spellings) builds that rule step by step against real Log4Shell variants.

## References

- [LogQL: Log queries](https://grafana.com/docs/loki/latest/query/log_queries/)
- [LogQL: Metric queries](https://grafana.com/docs/loki/latest/query/metric_queries/)
- [Loki: Label best practices](https://grafana.com/docs/loki/latest/get-started/labels/bp-labels/)
- [Loki ruler](https://grafana.com/docs/loki/latest/alert/)
- [pySigma Loki backend](https://github.com/grafana/pySigma-backend-loki)
- [Loki: Query best practices](https://github.com/grafana/loki/blob/main/docs/sources/query/bp-query.md)
- [Loki: Alerting and recording rules](https://github.com/grafana/loki/blob/main/docs/sources/alert/_index.md)
- [Loki: Structured metadata](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/structured-metadata.md)
- [Loki 1.6.0 changelog (analyze-labels)](https://github.com/grafana/loki/blob/main/CHANGELOG.md)
- [Neo23x0/log4shell-detector](https://github.com/Neo23x0/log4shell-detector)
- [Grafana: Threat hunting with Loki and Sigma](https://grafana.com/blog/2022/12/15/a-guide-to-cyber-threat-hunting-with-promtail-grafana-loki-sigma-and-grafana-cloud)
