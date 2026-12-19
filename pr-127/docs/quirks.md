# Language quirks

> Check how each SIEM's query language treats case, time and field names before you trust a converted rule.

Source: https://detection.studio/docs/quirks

The same Sigma condition can mean different things on different platforms, and the converter gives no warning when it does. These are the differences that most often turn a correct rule into a silent one, so read them before you trust a query you didn't test.

| Language | Quirk |
| --- | --- |
| [Splunk SPL](https://detection.studio/docs/late-events) | Field names are case-sensitive, but values are not. A scheduled search filters on `_time`, so events that arrive late fall outside its window. |
| [Kusto KQL](https://detection.studio/docs/defender) | Used by Sentinel and Defender, and unrelated to Kibana's KQL. `==` is case-sensitive and `=~` is not. `has` uses the term index, while `contains` scans every value. The Sigma backend writes `=~` and `contains`, so converted rules ignore case. |
| [Elastic ES\|QL, EQL, Lucene](https://detection.studio/docs/elastic) | Lucene matches `keyword` fields case-sensitively. EQL's `:` ignores case, and backend 2.3.0 wraps ES\|QL fields in `to_lower`. |
| [Grafana LogQL](https://detection.studio/docs/loki) | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. |
| [SQLite](https://detection.studio/docs/sqlite) | `LIKE` ignores case for ASCII letters only, so `É` and `é` differ. |

Each SIEM guide covers its quirks in depth, with live examples you can edit.

## References

- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
