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

A rule names a field and assumes the event holds a usable value in it. Any of the states below breaks that assumption, and each fails in its own way on each engine.

| State | Example | The event holds |
| --- | --- | --- |
| Missing | 4688 from Windows Server 2012 R2, which has no Creator Process Name | No \`ParentImage\` at all |
| Unmapped | Sysmon's \`OriginalFileName\` in \`_raw\`, with no search-time extraction for it | The value, but the query can't reach it |
| Empty | 4688 with command-line auditing turned off | \`CommandLine\` present, with an empty string |
| Misread | Sysmon's \`GrantedAccess\`, a hexadecimal bit mask stored as a string | The value, which a whole-value comparison misreads |

The sections below cover what the query does when the field is still missing, unreachable, empty or misread at run time.

<Cards>
<Card href="/docs/data-quality/field-mapping#ways-a-field-goes-wrong" title="Ways a field goes wrong">Catch names the pipeline doesn't know at conversion time.</Card>
<Card href="/docs/data-quality/validation#a-baseline-per-source" title="A baseline per source">Measure how often each source fills each field.</Card>
</Cards>

## Exclusions on a missing field

Contoso's software agent loads DLLs from \`C:\\Users\\Public\` with \`rundll32.exe\`, so the rule excludes it by parent. Some hosts still run Windows Server 2012 R2, whose 4688 events have no parent name.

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

Sigma's meaning is clear: the filter doesn't match an event without \`ParentImage\`, so \`not\` lets the event through and the 2012 R2 loader alerts. The Splunk query, \`NOT ParentImage="..."\`, keeps that meaning. Convert to ES|QL and Athena and read the exclusion. Both engines read a missing field as null. A comparison with null is neither true nor false, and \`WHERE\` drops the row, so the loader on the old server produces no alert while the same rule fires for it in Splunk. SQLite would do the same, but its backend wraps each exclusion in \`COALESCE(..., 0)\`, which turns the null into false and keeps the event.

The fix depends on intent. If an event without a parent should alert, it needs to stay in the results. Add the null case to the exclusion's negation in the target query, or keep that host group on a separate rule. If the field is required, say so with a \`ParentImage|exists: true\` selection, and let [Source and field validation](/docs/data-quality/validation) alert when the share of events without it rises.

## Engine behaviour by state

Three questions decide whether a rule fails loudly or matches nothing. The table asks each engine about a field name it doesn't know, an event without the field, and that event under \`not\`.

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

An unmapped field exists in the stored event but not in the form the query reads. Each engine decides differently where a stored value becomes a field.

| Engine | The field becomes queryable through | A rule that misses it |
| --- | --- | --- |
| Splunk | An index-time or search-time extraction for the sourcetype | A Sysmon rule run against a sourcetype without the Sysmon add-on finds no \`OriginalFileName\`, though a raw-text search would |
| Elastic | The index mapping, set by the index template | A field kept in \`_source\` under \`dynamic: false\` or past a mapping limit can't be searched by Lucene or EQL. ES\\|QL reads it only after \`SET unmapped_fields = "load"\` (GA in 9.5) |
| Loki | A parser stage such as \`\\| json\` or \`\\| logfmt\` after the stream selector | The \`json\` parser flattens nested keys with underscores, so \`process.command_line\` becomes \`process_command_line\` |
| Kusto | An explicit path into a \`dynamic\` column such as \`AdditionalFields\` | A misspelled key returns null without an error |

The test is the same on every engine. Take one raw event that holds the value, run the converted query against that event alone in the real engine, and confirm it matches. [Deployment validation](/docs/detection-as-code/deployment#run-it-in-the-siem) runs that check in CI.

## Empty values

An empty value is a field the log writes but doesn't fill. Event 4688 writes an empty \`CommandLine\` unless the "Include command line in process creation events" policy is on. The field is there, and its value is empty. A \`contains\` match fails on these as it would on a missing field. An exclusion passes them, in every engine, because an empty string differs from the excluded value.

Treat an empty value as a collection fault, not as a quiet event. The \`exists\` modifier is no help here, because the field exists. Test for the empty share per source instead, as [Source and field validation](/docs/data-quality/validation#a-baseline-per-source) does.

## Testing bits in a mask

A misread value is present and filled, and the rule compares it as the wrong kind of thing. Some fields pack several facts into one number. Sysmon event 10 records the rights a process asked for on another process in \`GrantedAccess\`, and reading LSASS memory needs \`PROCESS_VM_READ\`.

| \`GrantedAccess\` | [Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights) | \`PROCESS_VM_READ\` (\`0x0010\`) |
| --- | --- | --- |
| \`0x1010\` | \`QUERY_LIMITED_INFORMATION\`, \`VM_READ\` | Set |
| \`0x1418\` | \`QUERY_LIMITED_INFORMATION\`, \`QUERY_INFORMATION\`, \`VM_READ\`, \`VM_OPERATION\` | Set |
| \`0x1fffff\` | \`PROCESS_ALL_ACCESS\` | Set |
| \`0x101400\` | \`SYNCHRONIZE\`, \`QUERY_LIMITED_INFORMATION\`, \`QUERY_INFORMATION\` | Clear |
| \`0x14c0\` | \`QUERY_LIMITED_INFORMATION\`, \`QUERY_INFORMATION\`, \`CREATE_PROCESS\`, \`DUP_HANDLE\` | Clear |

The read bit is set whenever the second-to-last hex digit is odd. Sigma has no bitwise operator, so a regex tests that digit. Toggle rights below to compare it with a rule written from one tool's mask.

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

In field tests by MITRE's Center for Threat-Informed Defense (CTID), most benign LSASS access used \`0x1fffff\`, so this rule runs as a hunt until its [baseline](/docs/baselining) is quiet, and the exact-mask rule alerts. Without regex support, SigmaHQ's [suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) rule lists \`GrantedAccess|endswith\` values such as \`10\`, \`30\` and \`50\`.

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

Both match on \`svchost.exe\` and \`WerFault.exe\`, so an LSASS filter that approves either by name hides them.

## Test events for each state

Each state needs its own test event, because each one changes the result of a different condition. For every field a rule reads, add an event without it and an event where it is empty. Packed values such as \`GrantedAccess\` need one event for every bit pattern the rule depends on, including a pattern a broker such as seclogon produces. Then grade each event against the converted query in the real engine as well as against the Sigma rule, since the engines disagree about the missing case and a passing Sigma test says nothing about ES|QL or SQL.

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
//# sourceMappingURL=field-availability-TxN40TS8.js.map