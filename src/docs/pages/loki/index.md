---
icon: loki
title: Grafana Loki
description: Loki indexes stream labels but not the log lines themselves. A converted Sigma rule scans every line it can reach unless you narrow it with labels and line filters.
badges: ["linux / process_creation"]
---

Splunk and Elastic index every word in a log line, so a search for a rare string can jump straight to the events that contain it. Loki works differently. It indexes only the labels attached to each stream, such as `job`, `host` and `env`, and it reads the lines inside the streams you select one by one. A Sigma rule written with Splunk or Elastic in mind still converts and runs on Loki, but by default it scans every log line in the time range. Teams that bring Linux or application detections to Loki meet this as slow queries and heavy rule evaluation, and the fix lies in how the query is shaped rather than in the rule logic.

## What a default conversion costs

The rule below looks for `/dev/tcp/` in a command line, which is a common sign of a Bash reverse shell. Convert it with no pipeline and look at the query it produces.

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

The converted query has three parts, and each one adds work. Because the backend does not know which streams hold process creation events, it selects all of them, parses every line, and then runs a regular expression on the parsed field.

| Part | Cost |
|---|---|
| `{job=~".+"}` | Every stream. Nothing narrowed. |
| `\| logfmt` | Parses every line in those streams. |
| ``CommandLine=~`(?i).*/dev/tcp/.*` `` | A regex per parsed line. |

## Making Loki queries cheaper

Each of the steps below removes one of those costs. They apply to almost any converted rule, and the first one usually makes the biggest difference.

<Steps>

### Select specific streams

The stream selector is the only part of a LogQL query that uses the index, so it decides how much data the rest of the query has to read. Replace the catch-all selector with the labels your collection agent actually sets. Naming a single `job` label saves more work than any filter later in the query.

```logql [Before]
{job=~".+"} | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```
```logql [After]
{job="auditd", env="prod"} | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```

### Filter lines before parsing

Parsing is expensive, and most lines in a stream have nothing to do with the rule. The backend's `add_line_filters` option puts a line filter in front of the parser, so Loki drops most lines before it parses them. The option only does this for rules whose condition is a plain AND of conditions.

```logql
{job=~".+"} |~ `(?i).*/dev/tcp/.*` | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```

### Wrap the query in a metric for alerting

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

## Where Loki fits for detection

Loki works well for detection when the logs already arrive with good labels, because the stream selector can then do most of the narrowing. If everything arrives in one `job="syslog"` stream, every rule has to read all of it, and detection will be slow whatever you do to the query. In practice this makes Loki a good fit for Linux and application logs. For Windows event logs, a SIEM with field indexing is the better tool.

When you convert rules for deployment, prefer the `ruler` or `grafana_alerting` output formats. Both produce YAML that you can deploy as alert rules, rather than a bare query that you still have to wrap yourself.

## Query and alerting advice from the Loki documentation

Grafana's own guidance on queries and alert rules lines up with the steps above, and it adds a few points that matter once you run many rules.

Write each query in order of cost. Start with the narrowest time range and stream selector, follow with plain line filters (`|=`), then regex filters (`|~`), and only then a parser. The example at the end of this section shows the difference for an SSH rule.

Search unbounded values with line filters rather than labels. Grafana found that `{app="loki"} |= "level=error"` was as fast as a `level` label in many cases, and it avoids multiplying the number of streams. To find labels that already have too many values, run `logcli series --analyze-labels '{}'`, which lists the labels with the most values.

Set a `limit:` on each rule group, so one faulty rule cannot flood Alertmanager. If you use `add_line_filters`, note that OR'd line filters need Loki 3.0: the backend can write `|= "a" or "b"`, and older versions reject that syntax.

Grafana recommends Grafana-managed alert rules over rules in the Loki ruler. Grafana-managed rules can combine several data sources and handle the state where a query returns no data.

```logql [Before: parse everything]
{job="sshd"} | logfmt | msg=~"Failed password.*"
```
```logql [After: filter first]
{job="sshd"} |= "Failed password" | logfmt
```

## References

- [LogQL: Log queries](https://grafana.com/docs/loki/latest/query/log_queries/)
- [LogQL: Metric queries](https://grafana.com/docs/loki/latest/query/metric_queries/)
- [Loki: Label best practices](https://grafana.com/docs/loki/latest/get-started/labels/bp-labels/)
- [Loki ruler](https://grafana.com/docs/loki/latest/alert/)
- [pySigma Loki backend](https://github.com/grafana/pySigma-backend-loki)
- [Loki: Query best practices](https://github.com/grafana/loki/blob/main/docs/sources/query/bp-query.md)
- [Loki: Alerting and recording rules](https://github.com/grafana/loki/blob/main/docs/sources/alert/_index.md)
- [Grafana: Threat hunting with Loki and Sigma](https://grafana.com/blog/2022/12/15/a-guide-to-cyber-threat-hunting-with-promtail-grafana-loki-sigma-and-grafana-cloud)
