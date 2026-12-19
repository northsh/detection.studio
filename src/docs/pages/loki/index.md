---
icon: loki
title: Grafana Loki
description: Design labels for detection, map Sigma log sources onto streams and alert from the Loki ruler.
badges: ["linux / process_creation", "sshd"]
---

> [!TIP] Do this
> Decide the stream labels before you convert a single rule. Map each Sigma log source to one stream selector in a pipeline, turn on `add_line_filters`, and deploy single-event rules with `-f ruler`. Write correlation alerts by hand until the backend's ruler output handles them.

Loki is the right choice for detection when the logs already live there, which usually means Linux hosts, Kubernetes and application logs that a platform team ships with Grafana Alloy. It's cheap to store, LogQL reads well, and the ruler sends alerts to the same Alertmanager the on-call engineers already watch. Putting Windows event logs into Loki to run SigmaHQ's Windows rules is a mistake, because those rules match on dozens of fields per event and Loki has no field index to make that fast.

The reason is how Loki stores data. [Splunk](/docs/splunk) and Elasticsearch index every term in an event, so a rare string leads straight to the events that hold it. Loki indexes only the labels on each stream, such as `service_name` and `host`, and reads every line inside the streams you select. The rest of this page follows from that one design choice, which is why it starts with labels instead of rules.

## Label design comes first

The stream selector in braces is the only part of a LogQL query that uses the index, so it decides how many bytes the rest of the query reads. A rule that selects one stream of `sshd` logs reads megabytes, while the same rule with `{job=~".+"}` reads every stream you store. Good labels name where a line came from, not what it says.

| Put it in | Examples | Reason |
|---|---|---|
| Stream labels | `service_name`, `host`, `env`, `cluster` | A few dozen values each, and every rule selects on them |
| [Structured metadata](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/structured-metadata.md) | `pid`, `trace_id`, `pod` | High-cardinality values you still filter on, without new streams (Loki 3.0 and later) |
| The log line | user names, command lines, source addresses | Anything an attacker controls, matched with line filters and parsers |

The most common mistake is promoting a field to a label because a rule searching it is slow. Every distinct value of a label creates a new stream, so a `user` or `src_ip` label turns one stream into thousands and slows every query on the tenant, including the one you were trying to speed up.

> [!FIELD] Grafana Loki docs, 2020
> Loki 1.6.0 added `logcli series --analyze-labels` to find this mistake. The [label best practices](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/bp-labels.md) show it on a `requestId` label with 24,653 values across 24,979 streams, and advise keeping dynamic labels to tens of values. A process ID breaks that limit on a single busy host.

## Mapping log sources to streams

Without a [pipeline](/docs/pipelines), the backend has no idea which stream holds process creation events, so every rule starts with `{job=~".+"}` and parses lines with `logfmt`. The pipeline below fixes both for a fleet where Alloy ships [Tetragon](https://github.com/cilium/tetragon) exec events as JSON under `service_name="tetragon"` and sshd's syslog lines under `service_name="sshd"`. It sets the stream selector per Sigma log source with `set_custom_log_source`, picks the `json` parser for the exec stream, and maps Sigma's field names onto the flattened JSON keys that Loki's `json` parser produces.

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

Delete the pipeline and the query falls back to `{job=~".+"} | logfmt`, which is the shape every unmapped rule ends up with. It's best to keep this pipeline in the same repository as the Alloy configuration, so a renamed label shows up in review instead of breaking every rule without an error.

## Query shapes from the backend

Backend 0.17.0 writes a small number of LogQL shapes, and you'll review Loki rules faster if you recognise each one. All of the queries below come from `sigma convert -t loki` with the pipeline above saved as `labels.yml`.

| Rule | Converted query |
|---|---|
| No pipeline | ``{job=~".+"} \| logfmt \| CommandLine=~`(?i).*/dev/tcp/.*` `` |
| With `labels.yml` | ``{service_name=`tetragon`} \| json \| process_exec_process_arguments=~`(?i).*/dev/tcp/.*` `` |
| Adding `-O add_line_filters=true` | ``{service_name=`tetragon`} \|~ `(?i).*/dev/tcp/.*` \| json \| process_exec_process_arguments=~`(?i).*/dev/tcp/.*` `` |
| A keyword rule on `sshd` | ``{service_name=`sshd`} \|~ `(?i)Failed\ password` `` |

Two things stand out. Every string comparison becomes a case-insensitive regex, because Sigma ignores case and LogQL's `|=` doesn't. And without `add_line_filters` the parser runs on every line before anything is discarded, which is the most expensive way to evaluate a rule. With the option, Loki throws away most lines with a cheap line filter before it parses the rest. The backend only adds that filter when the rule's condition is a plain AND, so check the output of rules with `or` and `not`.

You'll want `add_line_filters` on for every rule. The duplicated regex looks wasteful, but the line filter runs on raw bytes and removes almost every line, while the field comparison after the parser keeps the match exact.

## Hunting in Explore

Sigma rules cover the things you already know to look for. For other questions, write LogQL by hand in Grafana Explore, and the same rule about labels applies, so start every query from a narrow selector. The queries in this section are hand-written, not backend output.

Stacking works in LogQL as a metric query. This one counts every distinct binary started on the fleet over a week and shows the rarest, which is the LogQL version of the parent and child stacking on the [SQLite](/docs/sqlite#stacking-parent-and-child) page. Giving `json` a single expression extracts only the binary path, so Loki doesn't build a label for every key in every Tetragon event, and the `by` clause groups on that one extracted label.

```logql [Hand-written: rare binaries]
bottomk(20,
  sum by (binary) (
    count_over_time({service_name="tetragon"} | json binary="process_exec.process.binary" [7d])
  )
)
```

For sshd, the `pattern` parser is a better way to extract fields than a regex, because it reads like the log line it parses and runs faster. The query below counts failed passwords per source address and keeps sources that tried more than 20 times in an hour.

```logql [Hand-written: sshd guessing per source]
sum by (src) (
  count_over_time({service_name="sshd"} |= "Failed password" | pattern "<_> from <src> port <_>" [1h])
) > 20
```

The `|=` filter there is case-sensitive, which is fine for a string that sshd writes the same way each time. Hand-edit a converted rule into `|=` only under that condition, because Sigma's `contains` ignores case and the backend's `|~ (?i)` is what keeps that promise.

## Alerting from the ruler

The Loki ruler evaluates metric queries on a schedule and sends anything that returns a value to Alertmanager. A log query returns lines, not numbers, so a rule has to be wrapped in `count_over_time` before the ruler can use it. The `ruler` output format does that wrapping and writes a rule group you can load with `lokitool rules sync` or `cortextool`.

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

The rule evaluates a one-minute window, so set the ruler's evaluation interval to one minute as well, or lines that arrive between evaluations go uncounted. That window is picked by each line's timestamp, so a line that Alloy ships two minutes late lands in a window the ruler has already evaluated, which is the [late events](/docs/late-events) problem every scheduled search has. Loki 2.x had a `ruler_evaluation_delay_duration` limit that shifted every evaluation back in time, but Loki 3.0 [removed it](https://github.com/grafana/loki/blob/main/tools/deprecated-config-checker/deleted-config.yaml). On Loki 3, the workaround is a wider range in the expression, such as `[10m]`, with the one-minute interval kept. The alert then stays firing for ten minutes after a match, and Alertmanager sends one notification for it rather than ten. You should set a `limit:` on each rule group too, so one bad rule can't flood Alertmanager.

Loki fails a metric query outright when any sample carries an `__error__` label, according to its [query reference](https://github.com/grafana/loki/blob/main/docs/sources/query/query_reference.md). The `json` parser meets a line it can't read, such as a plain-text startup message in the Tetragon stream, and tags that line instead of dropping it, and a negated Sigma filter such as `CommandLine!~` lets it through, as the missing field matches the negation. Each evaluation then fails instead of firing, and any real match in that window goes unreported. You can add `| __error__=""` after the parser with a `replace` postprocessing step, which works on the default format. In `-f ruler` output, pySigma 2.5 hands that step the rule as a dictionary and stops with a `TypeError`, so patch the YAML after conversion.

```yaml [drop-errors.yml]
name: Drop lines the parser rejected
priority: 100
postprocessing:
  - id: drop_parser_errors
    type: replace
    pattern: '\| json \|'
    replacement: '| json | __error__=`` |'
```

With `labels.yml` and this file, a curl rule with a negated filter converts to the query below.

```text
{service_name=`tetragon`} | json | __error__=`` | process_exec_process_binary=~`(?i).*/curl$` and process_exec_process_arguments!~`(?i).*example\.com.*`
```

The ruler can also tell you when a source goes quiet, which a rule that counts matches can't.

```logql [Hand-written: sshd stream silent for 15 minutes]
absent_over_time({service_name="sshd"}[15m])
```

The query returns 1 once the stream has written nothing for 15 minutes. One such alert per stream your rules read catches a dead Alloy agent before it costs you a week of detections. [Silent hosts](/docs/deeper/silent-hosts) covers the same check on other SIEMs.

### Correlation rules

Correlation rules convert to a metric query in the default format, and the `group-by` field becomes the `by` clause. Before reading on, look at this conversion of a correlation that groups failed sshd logins by `src` and try to say what Loki will return.

```text
sum by (src) (count_over_time({service_name=`sshd`} |~ `(?i)Failed\ password` [5m])) >= 20
```

There is no parser in the query, because the base rule only searches for a keyword, so `src` isn't extracted. Loki groups every line under one empty `src` value and the threshold counts failures from all sources together. A correlation's `group-by` field has to be either a stream label or a field the query parses, and only a stream label such as `host` works with the converted output unchanged.

Correlations also break the deployable formats. In backend 0.17.0, both `-f ruler` and `-f grafana_alerting` write the base rule's whole definition into the correlation's `expr` as a Python dictionary, which neither Loki nor Grafana can parse. Until that is fixed, write correlation alerts by hand from the hand-written sshd query above and keep the Sigma correlation in the repository as the documented intent.

## Attacker-controlled text

Application logs are where Loki is strongest, and they are also where the attacker writes the text you're matching. A line filter for one literal string is easy to step around when the application rewrites the string before it acts on it.

> [!FIELD] Florian Roth, 2021
> During Log4Shell, Florian Roth's [log4shell-detector](https://github.com/Neo23x0/log4shell-detector) checked log files for the characters of `${jndi:ldap:` in order, with anything in between. His reasoning was that the string can be obfuscated in so many ways that no reasonable regular expression covers them all. A Loki rule for `|= "${jndi:"` misses `${${lower:j}ndi:` for the same reason.

On Loki, match the structure of the attack instead of its spelling, such as a `${` nested inside another `${`. [Carets and quotes](/docs/deeper/obfuscation) covers the same problem for Windows command lines, with regular expressions that survive the escaping.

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
