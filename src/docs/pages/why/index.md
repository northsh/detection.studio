---
icon: why
title: Why Sigma
description: Sigma keeps a detection readable after pipelines, filters and correlations pile up.
---

Most detections start readable. A rule that looks for discovery tools such as `whoami` and `nltest` fits on one line in any query language, and anyone on the team can review it. The trouble starts when the rule meets production. It needs your index and field names, exclusions for the admins and agents that run those tools every day, and a threshold so that one `whoami` does not page anyone.

Each of those changes is small, but in a native query they all land in the same string. After a few months nobody can tell which part of the query is the detection, which part is plumbing, and which part is an exclusion someone added during an incident. This page builds one detection in four steps and shows the real converted output at each step, so you can see where the readability goes and how Sigma keeps it.

## One rule

The rule below matches seven Windows discovery tools by the path of the process. It names the log source it expects, and the target pipelines map its field names to each SIEM's schema.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows,kusto@microsoft_xdr" focus="9-18"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "whoami", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "nltest", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\nltest.exe", "CommandLine": "nltest /domain_trusts"},
  {"_expect": false, "_note": "notepad", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe"}
]
```

At this stage every target is still easy to read. The Splunk query is one `IN` list of 128 characters, ES|QL spells out seven `ends_with` calls, and Defender's KQL names its table. Switch between the tabs and notice that the Sigma rule stays the same while the field names change: `Image` becomes `process.executable` in Elastic and `FolderPath` in Defender. Those names belong to the pipeline, so they never appear in the rule.

## Exclusions

In any real network this rule fires all day. IT admins run `ipconfig` from their privileged access workstations, and an inventory agent runs `systeminfo` on every host each night. The usual fix in a SIEM is to append `NOT` clauses to the search, which is how exclusions end up buried in the middle of a detection.

Sigma keeps them in a separate [filter](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md) file instead. A filter names the rules it applies to and says what to exclude, and the converter merges it into the query for every target.

Before reading on, try to find the problem with this filter. The last test event is the same `nltest` an attacker ran, but from an admin account they stole, on an ordinary workstation.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows" focus="9-18"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "attacker", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": false, "_note": "admin on PAW", "Computer": "PAW-02.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Image": "C:\\Windows\\System32\\ipconfig.exe", "CommandLine": "ipconfig /all"},
  {"_expect": false, "_note": "inventory agent", "Computer": "WS-201.corp.example", "User": "NT AUTHORITY\\SYSTEM", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "Image": "C:\\Windows\\System32\\systeminfo.exe", "CommandLine": "systeminfo /fo csv"},
  {"_expect": true, "_note": "stolen admin", "Computer": "WS-114.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\nltest.exe", "CommandLine": "nltest /domain_trusts"}
]
```
```yaml filter focus="8-11"
title: Admins and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\adm-'
  selection_inventory:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
  condition: not 1 of selection_*
```

The filter trusts any `adm-` account wherever it runs, so the stolen admin account disappears from the results. Excluding by user alone is one of the most common tuning mistakes, because a stolen privileged account is exactly what an attacker wants to use.

The fix is to pair the account with something the attacker does not control. Here, admins only use their privileged access workstations, so the exclusion requires both the account and a `PAW-` host.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows" focus="9-18"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "attacker", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": false, "_note": "admin on PAW", "Computer": "PAW-02.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Image": "C:\\Windows\\System32\\ipconfig.exe", "CommandLine": "ipconfig /all"},
  {"_expect": false, "_note": "inventory agent", "Computer": "WS-201.corp.example", "User": "NT AUTHORITY\\SYSTEM", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "Image": "C:\\Windows\\System32\\systeminfo.exe", "CommandLine": "systeminfo /fo csv"},
  {"_expect": true, "_note": "stolen admin", "Computer": "WS-114.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\nltest.exe", "CommandLine": "nltest /domain_trusts"}
]
```
```yaml filter focus="8-10"
title: Admins on their workstations and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\adm-'
    Computer|startswith: 'PAW-'
  selection_inventory:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
  condition: not 1 of selection_*
```
```yaml pipeline target="splunk" focus="6-8"
name: Contoso Splunk indexes
priority: 100
transformations:
  - id: sysmon_index
    type: add_condition
    conditions:
      index: sysmon
      sourcetype: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
```

The Splunk tab now also carries the index and sourcetype from a site pipeline, because every real deployment has to say where its events live. Look at the converted query. The index, the detection, the admin exclusion and the inventory exclusion now sit in one line of 333 characters, and nothing in it says which part is which. In Sigma they are three files, each with a title, an owner and its own history.

> [!FIELD] Splunk Threat Research Team, 2021
> Splunk's own detections separate exclusions the same way. The [whoami discovery detection](https://github.com/splunk/security_content/blob/develop/detections/endpoint/system_user_discovery_with_whoami.yml) in ESCU ends with a `system_user_discovery_with_whoami_filter` macro, a placeholder where each customer adds exclusions without editing the detection. Sigma filters apply the same idea across every rule and every backend.

The Defender tab is gone from this block for an honest reason. The `microsoft_xdr` pipeline rejects a filter on `Computer`, because its field list for `DeviceProcessEvents` has no entry for that name. The [Advanced hunting](/docs/defender/hunting) page covers what the pipeline accepts.

## A threshold

One discovery command on its own is weak evidence, but four different ones from the same user on the same host within ten minutes is a pattern worth an alert. Sigma expresses that as a [correlation rule](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md) that refers to the base rule by name.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows" focus="22-33"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
---
title: Discovery burst on one host
correlation:
  type: value_count
  rules:
    - windows_discovery_command
  group-by:
    - Computer
    - User
  timespan: 10m
  condition:
    field: Image
    gte: 4
level: high
```
```yaml filter
title: Admins on their workstations and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\adm-'
    Computer|startswith: 'PAW-'
  selection_inventory:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
  condition: not 1 of selection_*
```
```yaml pipeline target="splunk"
name: Contoso Splunk indexes
priority: 100
transformations:
  - id: sysmon_index
    type: add_condition
    conditions:
      index: sysmon
      sourcetype: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
```

The Splunk query is now a search followed by `bin`, `stats dc(Image)` and a final `search value_count >= 4`. ES|QL adds `date_trunc` buckets and `count_distinct`. The threshold is correct in both, but you have to read to the last line to find it, and the exclusions from the previous step are still in the middle of the first line. This block has no test events because the docs' evaluator matches single events and does not count across them; the [Password spraying](/docs/deeper/spraying) page has an explorer for how correlation windows behave.

## What grew

The numbers below are the character counts of the real converted queries for each step. The Splunk column includes the site's index pipeline at every step, so its first row is longer than the 128 characters in the first block.

| Step | Sigma | Splunk | ES&#124;QL |
| --- | --- | --- | --- |
| One rule | 19 lines, 1 file | 210 characters | 385 characters |
| Exclusions | + 13 lines, 1 new file | 333 characters | 580 characters |
| A threshold | + 13 lines, 1 new file | 438 characters | 765 characters |

The length is not the real problem, since 765 characters is still a short query. The problem is that the native query has one author's intent mixed with three other people's decisions, and none of them is labelled. The Sigma version keeps each decision in a file that says what it is.

## Why that matters

**Review.** A change to an exclusion in Sigma is a two-line diff in a filter file, with the filter's title in the context. The same change in a native query is a modified character range in a long string, and the reviewer has to work out which clause moved.

**Ownership.** Detection engineers own the rule, the platform team owns the pipeline, and the SOC owns the filters for its environment. Sigma lets each team change its own file without touching the others. In a native query all three edit the same line, so every change risks breaking someone else's part.

**Explaining an alert.** When an analyst asks why something fired, the Sigma files answer in order: what the rule looks for, what was excluded and why, and what threshold applies. The native query answers the same question only for someone who can parse it.

**Changing many rules.** A new inventory agent needs one line in one filter, and the filter can name every rule it applies to. In native queries the same change means finding and editing every search that mentions the old agent, and hoping none were missed.

**Moving SIEMs.** The rule, the filter and the correlation stay the same when the target changes. Only the pipeline changes, and that work happens once for the platform rather than once per detection.

> [!TIP] Store the converted queries too
> Keep the generated queries in the same repository as the Sigma files, regenerated by CI. Reviewers then see both diffs in one pull request: the readable intent and the exact query that will run.

## What it costs

Sigma is another layer, and that layer has costs worth stating plainly. Backends have bugs, and a rule that converts cleanly can still produce a query that matches nothing; several pages on this site, such as [Community rules](/docs/packs/community), show real examples. Some ideas cannot be expressed at all: joins across tables, lookups against enrichment data and statistical baselines stay native. And a pipeline is code, so it needs the same testing as the rules it serves.

The trade is still worth it for most teams. The costs fall on a small number of pipelines and backends that are tested once, while the readability benefit applies to every rule and every person who reads one.

## References

- [Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Splunk ESCU: System User Discovery With Whoami](https://github.com/splunk/security_content/blob/develop/detections/endpoint/system_user_discovery_with_whoami.yml)
- [pySigma](https://github.com/SigmaHQ/pySigma)
