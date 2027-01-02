var e=`---
icon: database
title: Field availability
description: Tell a missing field from an unmapped one, an empty value and a misread one, and know how Splunk, Elastic, Kusto, SecOps, Loki and SQL treat each.
badges: ["fields", "process_access"]
---

> [!TIP] Page summary
> - Give every rule a test event without each field its filters read, and decide whether that event should alert.
> - Check each target's handling of a missing field under \`not\`. Splunk keeps the event, while ES|QL and SQL drop the row.
> - Read packed values such as \`GrantedAccess\` as the log writes them, and test the bits with a pattern instead of comparing whole values.

The same exclusion can let an event through in Splunk and drop it in ES|QL. Before changing the rule, check whether the event contains a usable value for the field you're testing.

| State | Example | The event holds |
| --- | --- | --- |
| Missing | 4688 from Windows Server 2012 R2, which has no Creator Process Name | No \`ParentImage\` at all |
| Unmapped | Sysmon's \`OriginalFileName\` in \`_raw\`, with no search-time extraction for it | The value, but the query can't reach it |
| Empty | 4688 with command-line auditing turned off | \`CommandLine\` present, with an empty string |
| Misread | Sysmon's \`GrantedAccess\`, a hexadecimal bit mask stored as a string | The value, which a whole-value comparison misreads |

Even after conversion succeeds, the query may be unable to reach a value you can see in the raw event. Start by distinguishing a missing field from an unmapped one, then check for empty values and values the rule misreads.

<Cards>
<Card href="/docs/data-quality/field-mapping#ways-a-field-goes-wrong" title="Ways a field goes wrong">Catch names the pipeline doesn't know at conversion time.</Card>
<Card href="/docs/data-quality/validation#a-baseline-per-source" title="A baseline per source">Measure how often each source fills each field.</Card>
</Cards>

## Exclusions on a missing field

An exclusion on \`ParentImage\` has nothing to compare on Windows Server 2012 R2, whose 4688 events have no parent name. Contoso still runs some, and its software agent loads DLLs from \`C:\\Users\\Public\` with \`rundll32.exe\`, so the rule excludes it by parent.

\`\`\`sigma live focus="9-10"
title: Rundll32 loads a DLL from the Public folder
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    CommandLine|contains: '\\Users\\Public\\'
  filter_main_agent:
    ParentImage: 'C:\\Program Files\\Contoso\\Agent\\agent.exe'
  condition: selection and not 1 of filter_main_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A loader started from cmd runs a DLL dropped in Public", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\x.dll,Start"},
  {"_expect": false, "_note": "The Contoso agent loads its plug-in from Public, which is approved", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Agent\\\\agent.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\Contoso\\\\plugin.dll,Run"},
  {"_expect": true, "_note": "The same loader on a 2012 R2 server, whose 4688 event has no parent name", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\x.dll,Start"},
  {"_expect": false, "_note": "Explorer opens display settings through a System32 DLL", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"}
]
\`\`\`

The loader on the 2012 R2 server alerts in Splunk and produces no alert in ES|QL or Athena. In Sigma, the filter doesn't match an event without \`ParentImage\`, so \`not\` lets the event through. The Splunk query, \`NOT ParentImage="..."\`, keeps that meaning. Convert to ES|QL and Athena and read the exclusion. Both engines read a missing field as null, a comparison with null is neither true nor false, and \`WHERE\` drops the row. SQLite would do the same, but its backend wraps each exclusion in \`COALESCE(..., 0)\`, which turns the null into false and keeps the event.

The fix depends on whether an event without a parent should alert. If it should, add the null case to the exclusion's negation in the target query, or keep that host group on a separate rule. If the field is required, say so with a \`ParentImage|exists: true\` selection, and let [Source and field validation](/docs/data-quality/validation) alert when the share of events without it rises.

## Engine behaviour by state

Splunk, Lucene and Loki run a query with an unknown field name, where ES|QL, Kusto, YARA-L and SQL can refuse it. The table also covers a missing field, alone and under \`not\`.

| Engine | Unknown field name | Event without the field | Same event under \`not field = x\` |
| --- | --- | --- | --- |
| Splunk SPL | Runs, matches nothing | No match | Kept with \`NOT field="x"\`, dropped with \`field!="x"\` |
| Elastic Lucene | Runs, matches nothing | No match | Kept |
| Elastic ES\\|QL | Fails with \`Unknown column\` when no queried index maps it, unless the query sets \`SET unmapped_fields = "nullify"\` | Null when another index maps it | Dropped |
| Kusto (Sentinel, Defender) | Fails to resolve the column | Empty string in a string column, null in a missing \`dynamic\` key | Kept for string columns |
| YARA-L (Google SecOps) | Fails to compile against the UDM schema | Reads as the field type's default, such as \`""\` or \`0\` | Kept |
| LogQL (Loki) | Runs, the label is empty | Empty label after the parser stage | Kept |
| SQL (SQLite, Athena, data lakes) | Fails for a missing column, runs for a missing JSON key | Null | Dropped, except where the backend adds \`COALESCE\`, as SQLite's does |

The engines that fail on an unknown field turn a typo into a rule error your [detection health](/docs/health) checks can see. The engines that run and match nothing hide it until a test event or a missed incident shows it. Kusto's \`column_ifexists()\` and Splunk's \`fillnull\` exist to make a query tolerate absent fields, and both hide the same mistakes they tolerate.

## Unreachable stored values

An unmapped field exists in the stored event but not in the form the query reads, and each engine decides differently where a stored value becomes a field.

| Engine | The field becomes queryable through | A rule that misses it |
| --- | --- | --- |
| Splunk | An index-time or search-time extraction for the sourcetype | A Sysmon rule run against a sourcetype without the Sysmon add-on finds no \`OriginalFileName\`, though a raw-text search would |
| Elastic | The index mapping, set by the index template | A field kept in \`_source\` under \`dynamic: false\` or past a mapping limit can't be searched by Lucene or EQL. ES\\|QL reads it only after \`SET unmapped_fields = "load"\` (GA in 9.5) |
| Loki | A parser stage such as \`\\| json\` or \`\\| logfmt\` after the stream selector | The \`json\` parser flattens nested keys with underscores, so \`process.command_line\` becomes \`process_command_line\` |
| Kusto | An explicit path into a \`dynamic\` column such as \`AdditionalFields\` | A misspelled key returns null without an error |

To find an unmapped field on any engine, take one raw event that holds the value, run the converted query against that event alone in the real engine, and confirm it matches. [Deployment validation](/docs/detection-as-code/deployment#run-it-in-the-siem) runs that check in CI.

## Empty values

Event 4688 writes an empty \`CommandLine\` unless the "Include command line in process creation events" policy is on. The field is there but empty. A \`contains\` match fails on these as it would on a missing field, and an exclusion passes them in every engine, because an empty string differs from the excluded value.

Treat an empty value as a collection fault, not as a quiet event. The \`exists\` modifier is no help here. Test for the empty share per source instead, as [Source and field validation](/docs/data-quality/validation#a-baseline-per-source) does.

## Testing bits in a mask

Comparing a bit mask as a whole value misreads it. The mask packs several facts into one number. Sysmon event 10 records the rights a process asked for on another process in \`GrantedAccess\`, and reading LSASS memory needs \`PROCESS_VM_READ\`.

| \`GrantedAccess\` | [Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights) | \`PROCESS_VM_READ\` (\`0x0010\`) |
| --- | --- | --- |
| \`0x1010\` | \`QUERY_LIMITED_INFORMATION\`, \`VM_READ\` | Set |
| \`0x1418\` | \`QUERY_LIMITED_INFORMATION\`, \`QUERY_INFORMATION\`, \`VM_READ\`, \`VM_OPERATION\` | Set |
| \`0x1fffff\` | \`PROCESS_ALL_ACCESS\` | Set |
| \`0x101400\` | \`SYNCHRONIZE\`, \`QUERY_LIMITED_INFORMATION\`, \`QUERY_INFORMATION\` | Clear |
| \`0x14c0\` | \`QUERY_LIMITED_INFORMATION\`, \`QUERY_INFORMATION\`, \`CREATE_PROCESS\`, \`DUP_HANDLE\` | Clear |

Look at the second-to-last hex digit. An odd digit means the read bit is set. Since Sigma has no bitwise operator, the rule uses a regex to check that digit. Toggle the rights below and compare the results with a rule based on one tool's mask.

<AccessMaskExplorer />

\`\`\`sigma live focus="8"
title: LSASS memory read access
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|re|i: '^0x[0-9a-f]*[13579bdf][0-9a-f]$'
  filter_main_edr:
    SourceImage: 'C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Mimikatz renamed as wuauhelper.exe opens LSASS with the rights to read memory", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown health.exe in ProgramData opens LSASS with full access", "SourceImage": "C:\\\\ProgramData\\\\svc\\\\health.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "An unknown dbg.exe in Public opens LSASS to read memory plus extra rights", "SourceImage": "C:\\\\Users\\\\Public\\\\dbg.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "The Contoso EDR sensor opens LSASS with full access, which is expected", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "The inventory agent opens LSASS only to query basic process details", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "The backup agent opens LSASS to query and synchronize, without reading memory", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\backup-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x101400"}
]
\`\`\`

Run the regex rule as a hunt until its [baseline](/docs/baselining) is quiet, and let the exact-mask rule alert. In field tests by MITRE's Center for Threat-Informed Defense (CTID), most benign LSASS access used \`0x1fffff\`. Without regex support, SigmaHQ's [suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) rule lists \`GrantedAccess|endswith\` values such as \`10\`, \`30\` and \`50\`.

### Brokered LSASS handles

[NanoDump](https://github.com/fortra/nanodump) can make seclogon or \`WerFault.exe\` open LSASS for it. The seclogon route's \`0x14c0\` in the last table row misses the regex. SigmaHQ covers both routes, and this converts them from a clone of [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma).

\`\`\`bash
sigma convert -t splunk -p splunk_windows \\
  rules/windows/process_access/proc_access_win_lsass_seclogon_access.yml \\
  rules/windows/process_access/proc_access_win_lsass_werfault.yml
\`\`\`

\`\`\`spl
TargetImage="*\\\\lsass.exe" SourceImage="*\\\\svchost.exe" GrantedAccess="0x14c0" CallTrace="*seclogon.dll*"

SourceImage="*\\\\WerFault.exe" TargetImage="*\\\\lsass.exe" GrantedAccess="0x1FFFFF"
\`\`\`

An LSASS filter that approves \`svchost.exe\` or \`WerFault.exe\` by name hides the matching route.

## Test events for each state

For every field a rule reads, add an event without it and an event where it is empty. Each state changes the result of a different condition. Packed values such as \`GrantedAccess\` need one event for every bit pattern the rule depends on, including a pattern a broker such as seclogon produces. Then grade each event against the converted query in the real engine as well as against the Sigma rule, since the engines disagree about the missing case and a passing Sigma test says nothing about ES|QL or SQL.

<Cards>
<Card href="/docs/testing">Keep these events next to the rule.</Card>
</Cards>

## References

- [Splunk: Difference between NOT and !=](https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.4/expressions-and-predicates/difference-between-and-not)
- [Elastic: Working with NULL values in ES|QL](https://www.elastic.co/docs/reference/query-languages/esql/esql-null-values)
- [Elastic: ES|QL unmapped fields](https://www.elastic.co/docs/reference/query-languages/esql/esql-unmapped-fields)
- [Microsoft: column_ifexists()](https://learn.microsoft.com/en-us/kusto/query/column-ifexists-function)
- [Google SecOps: YARA-L 2.0 language syntax](https://cloud.google.com/chronicle/docs/detection/yara-l-2-0-syntax)
- [Grafana Loki: Log queries](https://grafana.com/docs/loki/latest/query/log_queries/)
- [SQLite: NULL handling](https://www.sqlite.org/nulls.html)
- [Microsoft: 4688 A new process has been created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
- [Microsoft: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [SigmaHQ: Suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml)
- [NanoDump](https://github.com/fortra/nanodump)
`;export{e as default};
//# sourceMappingURL=field-availability-CXim0oSZ.js.map