# Grafana Loki

> Design labels for detection, map Sigma log sources onto streams and alert from the Loki ruler.

Source: https://detection.studio/docs/loki

> [!TIP] Do this
> 1. Decide the stream labels before you convert a rule.
> 2. Map each Sigma log source to one stream selector in a pipeline.
> 3. Convert with `-O add_line_filters=true` and deploy single-event rules with `-f ruler`.
> 4. Add an `absent_over_time` alert per stream your rules read.
> 5. Write correlation alerts by hand until the backend's ruler output handles them.

Use Loki for detection when the logs already live there: Linux hosts, Kubernetes and application logs shipped with Grafana Alloy. Keep Windows event logs out of it. Loki indexes only stream labels such as `service_name` and `host`, and reads every line inside the selected streams, so SigmaHQ's Windows rules, which match dozens of fields per event, have no index to use.

## Label design comes first

The stream selector in braces is the only part of a LogQL query that uses the index, so it decides how many bytes the rest of the query reads. A rule that selects one stream of `sshd` logs reads megabytes, while the same rule with `{job=~".+"}` reads every stream you store. Good labels name where a line came from, not what it says.

| Put it in | Examples | Reason |
|---|---|---|
| Stream labels | `service_name`, `host`, `env`, `cluster` | A few dozen values each, and every rule selects on them |
| [Structured metadata](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/structured-metadata.md) | `pid`, `trace_id`, `pod` | High-cardinality values you still filter on, without new streams (Loki 3.0 and later) |
| The log line | user names, command lines, source addresses | Anything an attacker controls, matched with line filters and parsers |

Don't promote a field to a label to speed up a slow rule. Every distinct value creates a new stream, so a `user` or `src_ip` label turns one stream into thousands and slows every query on the tenant.

> [!FIELD] Grafana Loki docs, 2020
> Loki 1.6.0 added `logcli series --analyze-labels` to find this mistake. The [label best practices](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/bp-labels.md) show it on a `requestId` label with 24,653 values across 24,979 streams, and advise keeping dynamic labels to tens of values. A process ID breaks that limit on a single busy host.

## Mapping log sources to streams

Without a [pipeline](https://detection.studio/docs/data-quality/field-mapping), every rule starts with `{job=~".+"}` and parses lines with `logfmt`. This pipeline is for a fleet where Alloy ships [Tetragon](https://github.com/cilium/tetragon) exec events as JSON under `service_name="tetragon"` and sshd's syslog under `service_name="sshd"`. It sets the selector per log source with `set_custom_log_source`, picks the `json` parser, and maps Sigma fields onto the flattened keys that parser produces.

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

Keep this pipeline in the repository that holds the Alloy configuration, so a renamed label shows up in review instead of breaking every rule without an error.

## Query shapes from the backend

These are backend 0.17.0's shapes, from `sigma convert -t loki` with the pipeline above saved as `labels.yml`.

| Rule | Converted query |
|---|---|
| No pipeline | ``{job=~".+"} \| logfmt \| CommandLine=~`(?i).*/dev/tcp/.*` `` |
| With `labels.yml` | ``{service_name=`tetragon`} \| json \| process_exec_process_arguments=~`(?i).*/dev/tcp/.*` `` |
| Adding `-O add_line_filters=true` | ``{service_name=`tetragon`} \|~ `(?i).*/dev/tcp/.*` \| json \| process_exec_process_arguments=~`(?i).*/dev/tcp/.*` `` |
| A keyword rule on `sshd` | ``{service_name=`sshd`} \|~ `(?i)Failed\ password` `` |

Every string comparison becomes a case-insensitive regex, as Sigma ignores case and LogQL's `|=` doesn't. Without `add_line_filters`, the parser runs on every line. With it, a line filter on raw bytes drops most lines first, and the field comparison after the parser keeps the match exact. The backend adds that filter only when the condition is a plain AND, so check rules with `or` and `not`.

## Hunting in Explore

Hunt in Grafana Explore with hand-written LogQL, starting from a narrow selector. [Stacking](https://detection.studio/docs/sqlite#stacking-parent-and-child) is a metric query. This one shows the 20 rarest binaries started over a week. Giving `json` one expression extracts only the binary path instead of every key in every Tetragon event.

```logql [Hand-written: rare binaries]
bottomk(20,
  sum by (binary) (
    count_over_time({service_name="tetragon"} | json binary="process_exec.process.binary" [7d])
  )
)
```

For sshd, use the `pattern` parser instead of a regex. This query keeps sources with more than 20 failed passwords in an hour.

```logql [Hand-written: sshd guessing per source]
sum by (src) (
  count_over_time({service_name="sshd"} |= "Failed password" | pattern "<_> from <src> port <_>" [1h])
) > 20
```

The case-sensitive `|=` is fine here, as sshd writes the string the same way each time. In converted rules keep the backend's `|~ (?i)`, which keeps Sigma's case promise.

## Alerting from the ruler

The ruler evaluates metric queries and sends results to Alertmanager. The `ruler` output format wraps each rule in `count_over_time` and writes a rule group you can load with `lokitool rules sync` or `cortextool`.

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

Set the ruler's evaluation interval to the rule's one-minute window. A line Alloy ships two minutes late lands in a window already evaluated, the [late events](https://detection.studio/docs/time#late-events) problem. Loki 3.0 [removed](https://github.com/grafana/loki/blob/main/tools/deprecated-config-checker/deleted-config.yaml) `ruler_evaluation_delay_duration`, so widen the range to `[10m]` and keep the one-minute interval. The alert then stays firing for ten minutes and Alertmanager sends one notification. Set a `limit:` on each rule group too.

Loki fails a metric query when any sample carries an `__error__` label ([query reference](https://github.com/grafana/loki/blob/main/docs/sources/query/query_reference.md)). A plain-text line in the Tetragon stream fails the `json` parser, and a negated filter such as `CommandLine!~` lets it through, so every evaluation fails and real matches go unreported.Add `| __error__=""` after the parser with a `replace` postprocessing step on the default format. In `-f ruler` output, pySigma 2.5 hands that step a dictionary and stops with a `TypeError`, so patch the YAML after conversion.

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

```logql
{service_name=`tetragon`} | json | __error__=`` | process_exec_process_binary=~`(?i).*/curl$` and process_exec_process_arguments!~`(?i).*example\.com.*`
```

The ruler can also tell you when a source goes quiet, which a rule that counts matches can't.

```logql [Hand-written: sshd stream silent for 15 minutes]
absent_over_time({service_name="sshd"}[15m])
```

It returns 1 once the stream has written nothing for 15 minutes, which catches a dead Alloy agent. [Silent hosts](https://detection.studio/docs/deeper/silent-hosts) covers the check on other SIEMs.

### Correlation rules

Correlation rules convert to a metric query in the default format, and the `group-by` field becomes the `by` clause. Before reading on, look at this conversion of a correlation that groups failed sshd logins by `src` and try to say what Loki will return.

```logql
sum by (src) (count_over_time({service_name=`sshd`} |~ `(?i)Failed\ password` [5m])) >= 20
```

The base rule is a keyword search, so the query has no parser to extract `src`. Loki groups every line under one empty `src` and counts failures from all sources together. Group by a stream label such as `host`, the only kind that works with the converted output unchanged.

In backend 0.17.0, `-f ruler` and `-f grafana_alerting` write the base rule into the correlation's `expr` as a Python dictionary, which neither Loki nor Grafana parses. Write correlation alerts by hand from the sshd query above, and keep the Sigma correlation in the repository as the intent.

## Attacker-controlled text

In application logs, the attacker writes the text you match, and the application may rewrite it before acting on it.

> [!FIELD] Florian Roth, 2021
> During Log4Shell, Florian Roth's [log4shell-detector](https://github.com/Neo23x0/log4shell-detector) checked log files for the characters of `${jndi:ldap:` in order, with anything in between. His reasoning was that the string can be obfuscated in so many ways that no reasonable regular expression covers them all. A Loki rule for `|= "${jndi:"` misses `${${lower:j}ndi:` for the same reason.

On Loki, match the structure of the attack instead of its spelling, such as a `${` nested inside another `${`. [Carets and quotes](https://detection.studio/docs/deeper/obfuscation) covers the same problem for Windows command lines, with regular expressions that survive the escaping.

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
