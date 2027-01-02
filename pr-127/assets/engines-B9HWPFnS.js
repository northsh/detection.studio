var e=`---
icon: elastic
title: Sigma on Elasticsearch
description: See where a converted Sigma rule behaves differently in ES|QL, EQL and Lucene, and which mistakes give no error.
---

For Sigma rules on Elasticsearch, use ES|QL or EQL with \`keyword\` fields. To see why, compare the events each query matched with those the original rule matched in rsigma, Detection Studio's evaluator.

Labs converted the same rules to all three query languages and ran the queries against recorded events. Lucene came furthest from the expected results.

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
| Lucene | Capital letters count. \`PowerShell.exe\` and \`powershell.exe\` are different words | Use ES\\|QL or EQL |
| Lucene | A regular expression that is too complex finds nothing | Rewrite it with \`contains\` |
| ES\\|QL | \`not X\` drops events that don't have the field | Add a check for the missing field |

The missing field is easy to overlook. A filter on \`ParentCommandLine\` drops every event from a log that doesn't record parent command lines.

\`\`\`sigma live targets="esql,lucene" focus="8-10"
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
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "auditd has no parent command line for this stop", "Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop cron"},
  {"_expect": false, "_note": "A package upgrade stops the service", "Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop cron", "ParentCommandLine": "/bin/sh /var/lib/dpkg/info/cron.prerm upgrade"}
]
\`\`\`

Sigma matches the first event. ES|QL leaves it out, because a comparison with a missing field gives neither true nor false there, and a \`where\` clause keeps only the rows that come out true.

## Refused with an error

| Language | Not accepted | Way out |
| --- | --- | --- |
| ES\\|QL, EQL | Keyword search, with no field name | Name the field, or use Lucene for that rule |
| ES\\|QL | A text field compared with a number, such as a port | Map the field as a number |
| EQL | Some combinations of backslashes and quotes | Use ES\\|QL |
| ES\\|QL, EQL | An \`ip\` field searched as text | Use \`cidr\` for addresses |
| All three | \`\\b\` and \`\\r\` in a regular expression | Write the words around it with \`contains\` |

A rule with thousands of hashes becomes a query too large to run. Put the hashes in a lookup list instead.

## Test the converted rule

Run each rule once against an event that it must match, in the system that will run it.

\`\`\`mermaid [Before a rule goes live]
flowchart TD
  A[Convert the rule] --> B[Load an event it must match]
  B --> C{{Found?}}
  C -->|yes| D[Load a harmless one]
  C -->|no| E[Compare fields, convert again]
  D --> F{{Quiet?}}
  F -->|yes| G[Deploy]
  F -->|no| E
\`\`\`

<Cards>
<Card href="/docs/elastic">Mappings, rule types and case sensitivity in Elastic.</Card>
<Card href="/docs/field-availability">Missing, empty and unmapped fields in each SIEM.</Card>
</Cards>
`;export{e as default};
//# sourceMappingURL=engines-B9HWPFnS.js.map