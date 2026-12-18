---
icon: loki
title: Grafana Loki
description: Loki indexes stream labels but not the log lines themselves. A converted Sigma rule scans every line unless you narrow it with labels.
badges: ["linux / process_creation"]
---

Splunk and Elastic index every word. Loki indexes only the labels on each stream, such as `job`, `host` and `env`, and scans the lines inside the streams you select. A rule written for Splunk or Elastic still runs on Loki, but it scans every log line.

## What you get by default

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

The default query has three costs:

| Part | Cost |
|---|---|
| `{job=~".+"}` | Every stream. Nothing narrowed. |
| `\| logfmt` | Parses every line in those streams. |
| ``CommandLine=~`(?i).*/dev/tcp/.*` `` | A regex per parsed line. |

## Make queries cheaper

<Steps>

### Select real streams

Name the labels your agent sets. A single `job` label saves more work than any filter later in the query.

```logql [Before]
{job=~".+"} | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```
```logql [After]
{job="auditd", env="prod"} | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```

### Filter lines before parsing

The backend's `add_line_filters` option puts a line filter in front of the parser, so most lines are dropped unparsed. It only does this for rules that are a plain AND of conditions.

```logql
{job=~".+"} |~ `(?i).*/dev/tcp/.*` | logfmt | CommandLine=~`(?i).*/dev/tcp/.*`
```

### Alert on a metric

The Loki ruler only alerts on metric queries. Wrap the log query in `count_over_time`.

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
> Never promote a high-cardinality value (`user`, `pid`, a command line) to a label to make a rule faster. It multiplies streams and slows every query.

## Opinions

- **Use Loki for logs you already label well.** If everything arrives in one `job="syslog"` stream, detection will be slow whatever you do.
- **Prefer `ruler` or `grafana_alerting` output.** Both produce YAML you can deploy, rather than a bare query.
- **Use Loki for Linux and app logs.** For Windows event logs, a SIEM with field indexing is the better tool.

## Tips from the Loki docs

- **Write the query in cost order.** Start with the narrowest time range and stream selector, then plain line filters (`|=`), then regex filters (`|~`), and only then a parser.
- **Search unbounded values with line filters.** Grafana found `{app="loki"} |= "level=error"` as fast as a `level` label in many cases, without multiplying the number of streams.
- **Check your labels for cardinality.** `logcli series --analyze-labels '{}'` lists the labels with the most values.
- **Limit each rule group.** A `limit:` on the group stops one faulty rule from flooding Alertmanager.
- **OR'd line filters need Loki 3.0.** With `add_line_filters`, the backend can write `|= "a" or "b"`, which older versions reject.
- **Prefer Grafana-managed alert rules.** Grafana recommends them over rules in the Loki ruler. They can combine data sources and handle the no-data state.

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
