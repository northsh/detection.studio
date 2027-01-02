---
icon: windows
title: Sysmon volume
description: Compare six Sysmon configurations by the events they write and the attack tests they still catch, then download Labs' own.
---

Before filtering a busy Sysmon log, you'll want to know whether you'd lose any of the events your rules rely on. Labs replayed the same recordings with and without a filter to check how much of the log it could discard before a rule missed a test it had picked up with full logging. The filtered configuration kept about a tenth of the events and the rules still matched the same tests.

<LabsSysmon />

| If you | Use |
| --- | --- |
| Can store about 10,000 events an hour per machine | Labs' configuration |
| Pay by the event | [sysmon-modular](https://github.com/olafhartong/sysmon-modular) with the [additions](#additions-for-sysmon-modular) below |
| Already run [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config) | The same registry lines, plus new programs and LSASS access |

The test machines had no users. Use the figures to compare configurations, then measure the volume on your own workstations, where users generate far more events.

## Install Labs' configuration

[Download sysmon-labs.xml](/downloads/labs/sysmon-labs.xml). It works with Sysmon 15 and is under the MIT licence.

```powershell [As administrator]
Sysmon64.exe -accepteula -i sysmon-labs.xml   # first time
Sysmon64.exe -c sysmon-labs.xml               # change it later
```

Sysmon adds to the [audit policy and PowerShell logs](/docs/labs/log-order#windows). It doesn't replace them.

## Events it filters

Registry events account for nine tenths of the unfiltered log, so changes here have a large effect on volume. The filter looks at folders and keys. Where it names a Windows program, it also checks what the program did, since another file could have the same name.

| Event | Before | After | Left out |
| --- | --- | --- | --- |
| 12 registry key made | 69,576 | 356 | New empty keys, except those that rules read |
| 13 registry value set | 25,215 | 4,533 | Updates, telemetry and the installer |
| 11 file created | 4,125 | 2,009 | Windows' component store and compiled .NET code. New programs still show as event 29 |
| 2 file time changed | 1,300 | 64 | Files unpacked by the installer |
| 26 file deleted | 1,256 | 847 | The same folders as event 11 |
| 10 process opened | 703 | 8 | Windows' service host opening LSASS without the right to read its memory |

If you still need to reduce the volume, look at event 26 first. Few rules read it, so check which of yours depend on it before you drop it.

## Additions for sysmon-modular

These lines took sysmon-modular from 1,058 matched tests to 1,200, for 84 more events an hour. The first logs every program start. The other seven cover registry keys that switch off protection or open remote desktop.

```xml [Before the closing EventFiltering tag]
<RuleGroup name="" groupRelation="or">
  <ProcessCreate onmatch="include">
    <Image condition="contains">\</Image>
  </ProcessCreate>
</RuleGroup>

<RuleGroup name="" groupRelation="or">
  <RegistryEvent onmatch="include">
    <TargetObject condition="contains">\CurrentVersion\Policies\</TargetObject>
    <TargetObject condition="contains">\Policies\Microsoft\</TargetObject>
    <TargetObject condition="contains">\Internet Settings\</TargetObject>
    <TargetObject condition="contains">\CurrentVersion\Explorer\Advanced\</TargetObject>
    <TargetObject condition="contains">\Control\WMI\Autologger\</TargetObject>
    <TargetObject condition="contains">\Control\Terminal Server\</TargetObject>
    <TargetObject condition="contains">\Control Panel\Desktop\</TargetObject>
  </RegistryEvent>
</RuleGroup>
```

SwiftOnSecurity's configuration logs process starts already, so it needs only the second group.

## Mistakes that cost events

| Mistake | Effect |
| --- | --- |
| `excludes any` used for `excludes all` | It is true as soon as one word is missing, so the line applies to nearly every event |
| An event in both an include and an exclude | Exclude wins, and the event is not logged |
| Lines for different fields without `groupRelation="or"` | All of them have to fit. "Unsigned" or "in a user's folder" turns into both at once |
| `FileDelete` (23) in place of 26 | Sysmon keeps a copy of each deleted file, which can fill the disk |
| No `IMPHASH` in the hashes | Rules that recognise a renamed tool by its import hash stop working |
| A rule on `HKCU` | Sysmon writes a user's keys as `HKU\<SID>` |

## Method behind the figures

If you ran each attack afresh for every configuration, you'd have trouble telling whether a missing event was down to the filter or to a difference in the way the attack ran that time.

Follow one recording through the diagram. Labs recorded 102 sessions with nearly all of Sysmon switched on, then replayed the same events through each configuration.

<Flow title="One recording, six configurations" :steps="[
  { label: 'Full recording', kind: 'store', sub: 'Windows Server 2022' },
  { label: 'Replay', kind: 'process', sub: 'applies the XML filter', via: 'read by' },
  { label: 'Outcome', kind: 'concept', via: 'gives', branches: [
    { label: 'Events an hour', kind: 'query', sub: 'between the tests' },
    { label: 'Tests matched', kind: 'query', sub: 'all Windows logs', accent: true },
  ] },
]" />

To check how closely replay reflected a live system, Labs repeated 25 tests on a machine with its configuration installed. The same tests matched in both runs.

Bear in mind that the team chose the additions using tests on this system, which gives them an advantage in the comparison. The six configurations kept the same order on Windows 11 and Server 2025.

<Cards>
<Card href="/docs/sources/windows-endpoint">Roll out Sysmon and check that it keeps logging.</Card>
</Cards>

## References

- [Microsoft: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [SwiftOnSecurity: sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
