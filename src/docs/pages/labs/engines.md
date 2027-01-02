---
icon: elastic
title: Sigma on Elasticsearch
description: See where a converted Sigma rule behaves differently in ES|QL, EQL and Lucene, and which mistakes give no error.
---

Elasticsearch can accept a query and return a different set of events from the ones you expected when you wrote the Sigma rule. That difference is easy to miss if you've only tested the rule before conversion.

Labs checked which events matched in rsigma, Detection Studio's evaluator, then converted the same rules to three query languages and ran each query against the recorded events. Lucene came furthest from the expected results. For these rules we'd start with ES|QL or EQL and use `keyword` fields.

<LabsEngines />

<Flow title="One check" :steps="[
  { label: 'Sigma rule', kind: 'file', icon: 'rule' },
  { label: 'pySigma', kind: 'process', sub: 'converts it', via: 'read by' },
  { label: 'Elasticsearch', kind: 'service', sub: 'holds recorded events', via: 'runs the query', icon: 'elastic' },
  { label: 'Same events?', kind: 'decision', sub: 'compared with rsigma', via: 'returns', accent: true },
]" />

The run used Elasticsearch 9.6.0 in December 2026. Newer versions of the [pySigma backend](https://github.com/SigmaHQ/pySigma-backend-elasticsearch) may behave differently.

## Wrong without an error

Start with the cases where Elasticsearch accepts the query. A deployed rule can look healthy while it misses the events in the table.

| Language | Trap | Way out |
| --- | --- | --- |
| Lucene | Capital letters count. `PowerShell.exe` and `powershell.exe` are different words | Use ES\|QL or EQL |
| Lucene | A regular expression that is too complex finds nothing | Rewrite it with `contains` |
| ES\|QL | `not X` drops events that don't have the field | Add a check for the missing field |

Consider a rule for someone stopping cron. You'd like to ignore the stop that happens during a package upgrade, so the filter looks at `ParentCommandLine`. Compare the two events below. What evidence does the filter have to work with in the first one?

```sigma live targets="esql,lucene" focus="8-10"
title: Cron service stopped
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains: 'systemctl stop cron'
  filter_package:
    ParentCommandLine|contains: 'dpkg'
  condition: selection and not filter_package
level: medium
```
```json events
[
  {"_expect": true, "_note": "auditd has no parent command line for this stop", "Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop cron"},
  {"_expect": false, "_note": "A package upgrade stops the service", "Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop cron", "ParentCommandLine": "/bin/sh /var/lib/dpkg/info/cron.prerm upgrade"}
]
```

Sigma matches the first event because there's nothing to identify the stop as part of an upgrade. In ES|QL the comparison against the missing value produces neither true nor false, and negating it still doesn't give you true. The `where` clause keeps only rows for which the condition is true, so you lose the very event you wanted to investigate.

## Refused with an error

When the engine rejects the query you have a more visible clue. Compare the field type and the operation in the error with the combinations below before changing the rule.

| Language | Not accepted | Way out |
| --- | --- | --- |
| ES\|QL, EQL | Keyword search, with no field name | Name the field, or use Lucene for that rule |
| ES\|QL | A text field compared with a number, such as a port | Map the field as a number |
| EQL | Some combinations of backslashes and quotes | Use ES\|QL |
| ES\|QL, EQL | An `ip` field searched as text | Use `cidr` for addresses |
| All three | `\b` and `\r` in a regular expression | Write the words around it with `contains` |

If a rule contains thousands of hashes, even a query that uses the right field types can grow too large for Elasticsearch to run once the converter has written out a comparison for each hash. Put the hashes in a lookup list instead.

## Test the converted rule

Choose an event you know the rule should match and run the converted query against it in the system you'll use in production. For the cron example, make sure your test includes the event without a parent command line.

```mermaid [Before a rule goes live]
flowchart TD
  A[Convert the rule] --> B[Load an event it must match]
  B --> C{{Found?}}
  C -->|yes| D[Load a harmless one]
  C -->|no| E[Compare fields, convert again]
  D --> F{{Quiet?}}
  F -->|yes| G[Deploy]
  F -->|no| E
```

<Cards>
<Card href="/docs/elastic">Mappings, rule types and case sensitivity in Elastic.</Card>
<Card href="/docs/field-availability">Missing, empty and unmapped fields in each SIEM.</Card>
</Cards>
