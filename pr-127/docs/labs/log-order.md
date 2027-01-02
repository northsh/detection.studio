# Logs to enable first

> Put log sources in order by the attack tests they add, for Windows, Linux and macOS.

Source: https://detection.studio/docs/labs/log-order

If you can collect only one log to begin with, record process starts with full command lines. On Windows, Linux and macOS, rules that read this log matched more of the tests recorded by Labs than rules on any other log. Switch a source off below to see which tests the remaining logs still cover.

<LabsLogOrder />

Read the bars from the top down. Each bar adds only the tests that the logs above it missed. The order can change with each import of the tests and rules published in [Labs](https://detection.studio/labs).

> [!NOTE] A small bar can still matter to you
> The bars count tests, and some attacks have more tests than others. A log that adds five tests may be the only one that shows an attack you care about.

## Windows

Windows logs little of this until you ask for it. The chart compares the same tests on the same system with five logging setups, from Windows as installed to Sysmon with nearly every event type switched on and hardly any filter.

<LabsVolumes />

The first two steps need no extra software.

| Order | Switch on | Watch for |
| --- | --- | --- |
| 1 | [Process creation with command lines](https://detection.studio/docs/sources/windows#audit-policy) | The command line is a second setting. Without it you get the program's name only |
| 2 | [PowerShell script blocks](https://detection.studio/docs/sources/windows-channels#powershell-4104-script-blocks) | The log overwrites itself when it is full, so make it larger or ship it at once |
| 3 | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) for registry values and new files | The registry events are loud without a [filter](https://detection.studio/docs/labs/sysmon) |
| 4 | The rest of the audit policy and of Sysmon | Each adds a few tests, and most are cheap |

## Linux

On Linux, auditd covers most of the recorded tests.

| Order | Switch on | Watch for |
| --- | --- | --- |
| 1 | Program starts, as `execve` and `execveat` in 64 and 32 bit | One start is [several records](https://detection.studio/docs/sources/linux-macos#auditd-records), which your collector has to join |
| 2 | Watches on files that attackers change | Changes made inside a shell start no program. [auditd for daily use](https://detection.studio/docs/labs/auditd) has a list |

## macOS

Apple's Endpoint Security events cover both logs. Process starts matched most of the tests, new files added a few more, and the program that reads them needs Full Disk Access but no kernel extension.

## Check that it arrives

A missing log and a quiet rule look the same in a SIEM. Test each log once, from the machine to the search.

```mermaid [One harmless event per log]
flowchart TD
  A[Do one harmless thing] --> B[Find its event in the SIEM]
  B --> C[Check the fields your rules read]
  C --> D[Alert when the machine goes quiet]
```

- [Source and field validation](https://detection.studio/docs/data-quality/validation): Searches for empty fields and silent sources.
- [Log cost and detection value](https://detection.studio/docs/coverage/log-costs): Choose which logs to index and which to archive.
