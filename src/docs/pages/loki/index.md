---
icon: loki
title: Grafana Loki
description: Design labels for detection, map Sigma log sources onto streams and alert from the Loki ruler.
badges: ["linux / process_creation", "sshd"]
---

> [!TIP] Page summary
> - Decide the stream labels before you convert a rule.
> - Map each Sigma log source to one stream selector in a pipeline.
> - Convert with `-O add_line_filters=true` and deploy single-event rules with `-f ruler`.
> - Add an `absent_over_time` alert per stream your rules read.
> - Write correlation alerts by hand until the backend's ruler output handles them.

If Grafana Alloy already sends your Linux, Kubernetes and application logs to Loki, you can run detections there. Keep Windows event logs elsewhere. Loki indexes only stream labels such as `service_name` and `host`, then reads every line in the streams you select. That leaves SigmaHQ's Windows rules without an index for the dozens of fields they check in each event.

## Label design comes first

Only the stream selector in braces uses the index. Compare the few megabytes Loki has to read when you limit a rule to one stream of `sshd` logs with the cost of using `{job=~".+"}`, which selects every stream with a non-empty job label. Streams without that label won't be searched.

Use labels to identify where a line came from and let the parser work out what it says.

| Put it in | Examples | Reason |
|---|---|---|
| Stream labels | `service_name`, `host`, `env`, `cluster` | A few dozen values each, and every rule selects on them |
| [Structured metadata](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/structured-metadata.md) | `pid`, `trace_id`, `pod` | High-cardinality values you still filter on, without new streams (Loki 3.0 and later) |
| The log line | user names, command lines, source addresses | Anything an attacker controls, matched with line filters and parsers |

It might seem helpful to give a slow rule a more specific label. Before you do, count the different values that field can take. Using `user` or `src_ip` as a label could split one stream into thousands and slow down other queries for the same tenant.

<LokiLabelExplorer />

> [!FIELD] Grafana Loki docs, 2020
> Run `logcli series --analyze-labels`, added in Loki 1.6.0, to find labels with too many values. The [label best practices](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/bp-labels.md) show it on a `requestId` label with 24,653 values across 24,979 streams, and advise keeping dynamic labels to tens of values. A process ID breaks that limit on a single busy host.

## Mapping log sources to streams

The [pipeline](/docs/data-quality/field-mapping) tells the converter which stream to search and how to read its lines. Without one, the queries start with `{job=~".+"}` and use `logfmt` to parse the results. That combination can be expensive and still leave you without the fields you need.

In this fleet Alloy sends [Tetragon](https://github.com/cilium/tetragon) exec events as JSON under `service_name="tetragon"` and sshd's syslog under `service_name="sshd"`. Follow the pipeline from the `set_custom_log_source` step that selects a stream for each source to the `json` parser. The field mappings use the flattened keys that parser produces.

```sigma live targets="loki" [Bash reverse shell]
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
```yaml pipeline focus="5-11"
name: Loki streams for Linux
priority: 20
allowed_backends:
  - loki
transformations:
  - id: exec_stream
    type: set_custom_log_source
    selection:
      service_name: tetragon
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: exec_json
    type: set_custom_attribute
    attribute: loki_parser
    value: json
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: exec_fields
    type: field_name_mapping
    mapping:
      CommandLine: process_exec_process_arguments
      Image: process_exec_process_binary
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: sshd_stream
    type: set_custom_log_source
    selection:
      service_name: sshd
    rule_conditions:
      - type: logsource
        service: sshd
```

Keep this pipeline next to the Alloy configuration, so a renamed label shows up in review.

## Query shapes from the backend

Compare the stream selector and parser in each query, and where the line filter goes. Backend 0.17.0 wrote them from `sigma convert -t loki`, with the pipeline above saved as `labels.yml`.

| Rule | Converted query |
|---|---|
| No pipeline | ``{job=~".+"} \| logfmt \| CommandLine=~`(?i).*/dev/tcp/.*` `` |
| With `labels.yml` | ``{service_name=`tetragon`} \| json \| process_exec_process_arguments=~`(?i).*/dev/tcp/.*` `` |
| Adding `-O add_line_filters=true` | ``{service_name=`tetragon`} \|~ `(?i).*/dev/tcp/.*` \| json \| process_exec_process_arguments=~`(?i).*/dev/tcp/.*` `` |
| A keyword rule on `sshd` | ``{service_name=`sshd`} \|~ `(?i)Failed\ password` `` |

Every string comparison becomes a case-insensitive regex. Sigma ignores case and LogQL's `|=` doesn't. `add_line_filters` puts a filter on raw bytes before the parser, so most lines are dropped before parsing, and the field comparison keeps the match exact. The backend adds it only when the condition is a plain AND, so check rules with `or` and `not`.

## Hunting in Explore

Before turning a match into an alert, try a narrow stream selector in Grafana Explore. This hand-written LogQL query uses [Stacking](/docs/sqlite#stacking-parent-and-child) to find the 20 rarest binaries started over a week. It's a metric query, so it only needs the binary path for the count. Passing one expression to `json` saves extracting every other key in each Tetragon event.

```logql [Hand-written: rare binaries]
bottomk(20,
  sum by (binary) (
    count_over_time({service_name="tetragon"} | json binary="process_exec.process.binary" [7d])
  )
)
```

For sshd, this query keeps sources with more than 20 failed passwords in an hour.

```logql [Hand-written: sshd guessing per source]
sum by (src) (
  count_over_time({service_name="sshd"} |= "Failed password" | regexp "from (?P<src>\\S+) port \\d+ ssh2$" [1h])
) > 20
```

Anchor the address to the end of the line. sshd logs the user name the client sent, so a login as `x from 198.51.100.9 port 1` puts a second address in the line, and the shorter `pattern "<_> from <src> port <_>"` counts that one.

The case-sensitive `|=` is fine here. sshd writes the string the same way each time. In converted rules keep the backend's `|~ (?i)`, which ignores case as Sigma does.

## Alerting from the ruler

Convert with `-f ruler` to get a rule group you can load with `lokitool rules sync` or `cortextool`. The format wraps each rule in `count_over_time`, as the ruler evaluates metric queries and sends results to Alertmanager.

```bash
sigma convert -t loki -p labels.yml -O add_line_filters=true -f ruler rules/ > sigma-rules.yaml
```

```yaml [Converted with -f ruler, without add_line_filters]
groups:
- name: Sigma rules
  rules:
  - alert: Bash_reverse_shell
    annotations:
      description: null
      summary: Bash reverse shell
    expr: sum(count_over_time({service_name=`tetragon`} | json | process_exec_process_arguments=~`(?i).*/dev/tcp/.*`
      [1m])) or vector(0) > 0
    labels:
      severity: high
```

Widen the range to `[10m]` and keep a one-minute interval. The ruler has no evaluation delay. A line Alloy ships two minutes late falls in a one-minute window the ruler has already evaluated, as [late events](/docs/time#late-events) shows, and Loki 3.0 [removed](https://github.com/grafana/loki/blob/main/tools/deprecated-config-checker/deleted-config.yaml) the old `ruler_evaluation_delay_duration`. The alert stays firing for ten minutes and Alertmanager sends one notification. Set a `limit:` on each rule group too.

Loki fails a metric query when any sample carries an `__error__` label ([query reference](https://github.com/grafana/loki/blob/main/docs/sources/query/query_reference.md)). A plain-text line in the Tetragon stream fails the `json` parser, and a negated filter such as `CommandLine!~` keeps that line, so every evaluation fails and sends no alert, real matches included. Add `| __error__=""` after the parser with a `replace` postprocessing step on the default format. In `-f ruler` output, pySigma 2.5 hands that step a dictionary and stops with a `TypeError`, so patch the YAML after conversion.

```yaml [drop-errors.yml]
name: Drop lines the parser rejected
priority: 100
postprocessing:
  - id: drop_parser_errors
    type: replace
    pattern: '\| json \|'
    replacement: '| json | __error__=`` |'
```

The `__error__` filter comes right after the parser when a curl rule with a negated filter is converted with `labels.yml` and this file.

```logql
{service_name=`tetragon`} | json | __error__=`` | process_exec_process_binary=~`(?i).*/curl$` and process_exec_process_arguments!~`(?i).*example\.com.*`
```

If Alloy stops sending sshd events, a rule that counts suspicious logons can look much the same as it does on a quiet day. Give the ruler a separate check for the arrival of the log itself.

```logql [Hand-written: sshd stream silent for 15 minutes]
absent_over_time({service_name="sshd"}[15m])
```

This query returns 1 once the `sshd` stream has written nothing for 15 minutes, which catches a dead Alloy agent.

<Cards>
<Card href="/docs/deeper/silent-hosts">The same check on other SIEMs.</Card>
</Cards>

### Correlation rules

Correlation rules convert to a metric query in the default format, and the `group-by` field becomes the `by` clause. Before reading on, look at this conversion of a correlation that groups failed sshd logins by `src` and try to say what Loki will return.

```logql
sum by (src) (count_over_time({service_name=`sshd`} |~ `(?i)Failed\ password` [5m])) >= 20
```

> [!SUCCESS]- Show the answer
> The base rule is a keyword search, so the query has no parser to extract `src`, and Loki groups every line under one empty `src` and counts all sources together. Group by a stream label such as `host` instead.

In backend 0.17.0, `-f ruler` and `-f grafana_alerting` write the base rule into the correlation's `expr` as a Python dictionary, which neither Loki nor Grafana parses. Write correlation alerts by hand from the sshd query above, and keep the Sigma correlation in the repository as the intent.

## Attacker-controlled text

In application logs the attacker writes the text you match, and the application may rewrite it before acting on it.

> [!FIELD] Florian Roth, 2021
> A Loki rule for `|= "${jndi:"` misses `${${lower:j}ndi:`, one of many obfuscated forms of the Log4Shell string. Florian Roth reasoned that no reasonable regular expression covers them all, so his [log4shell-detector](https://github.com/Neo23x0/log4shell-detector) checked log files for the characters of `${jndi:ldap:` in order, with anything in between.

On Loki, match the structure of the attack instead of its spelling, such as a `${` nested inside another `${`.

<Cards>
<Card href="/docs/deeper/obfuscation">The same problem in Windows command lines, with regular expressions that still match.</Card>
</Cards>

## References

- [pySigma Loki backend](https://github.com/grafana/pySigma-backend-loki)
- [LogQL: Log queries](https://grafana.com/docs/loki/latest/query/log_queries/)
- [LogQL: Metric queries](https://grafana.com/docs/loki/latest/query/metric_queries/)
- [Loki: Label best practices](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/bp-labels.md)
- [Loki: Structured metadata](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/structured-metadata.md)
- [Loki: Query best practices](https://github.com/grafana/loki/blob/main/docs/sources/query/bp-query.md)
- [Loki: Alerting and recording rules](https://github.com/grafana/loki/blob/main/docs/sources/alert/_index.md)
- [Loki 1.6.0 changelog (analyze-labels)](https://github.com/grafana/loki/blob/main/CHANGELOG.md)
- [Loki: removed configuration settings](https://github.com/grafana/loki/blob/main/tools/deprecated-config-checker/deleted-config.yaml)
- [Cilium Tetragon](https://github.com/cilium/tetragon)
- [Neo23x0/log4shell-detector](https://github.com/Neo23x0/log4shell-detector)
- [Grafana: Threat hunting with Loki and Sigma](https://grafana.com/blog/2022/12/15/a-guide-to-cyber-threat-hunting-with-promtail-grafana-loki-sigma-and-grafana-cloud)
- [Loki: Pipeline errors in metric queries](https://github.com/grafana/loki/blob/main/docs/sources/query/query_reference.md)
