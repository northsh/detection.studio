---
icon: onboard
title: Logs to enable first
description: Put log sources in order by the attack tests they add, for Windows, Linux and macOS.
---

If you're deciding which log to collect first, the useful comparison is how many tests each source helps you recognise. On Windows, Linux and macOS, rules that read process starts with full command lines matched more of the tests recorded by Labs than rules on any other log.

Once you have process starts, a second log that matches hundreds of tests may add very little if those are the same tests your process rules already pick up. Try switching a log off below. The tests you lose are the ones you'd have trouble recognising with the other sources alone.

<LabsLogOrder />

Read the bars from the top down. Each bar adds only the tests that the logs above it missed. The order can change with each import of the tests and rules published in [Labs](/labs).

> [!NOTE] A small bar can still matter to you
> The bars count tests, and some attacks have more tests than others. A log that adds five tests may be the only one that shows an attack you care about.

## Windows

Windows records little of this activity by default. To see how much you gain at each step, compare the results of running the same tests on the same system under five configurations ranging from a fresh installation of Windows to Sysmon with almost every event type enabled and hardly any filtering.

<LabsVolumes />

The first two steps need no extra software.

| Order | Switch on | Watch for |
| --- | --- | --- |
| 1 | [Process creation with command lines](/docs/sources/windows#audit-policy) | The command line is a second setting. Without it you get the program's name only |
| 2 | [PowerShell script blocks](/docs/sources/windows-channels#powershell-4104-script-blocks) | The log overwrites itself when it is full, so make it larger or ship it at once |
| 3 | [Sysmon](/docs/sources/windows-endpoint) for registry values and new files | The registry events are loud without a [filter](/docs/labs/sysmon) |
| 4 | The rest of the audit policy and of Sysmon | Each adds a few tests, and most are cheap |

## Linux

On Linux, auditd covers most of the recorded tests.

| Order | Switch on | Watch for |
| --- | --- | --- |
| 1 | Program starts, as `execve` and `execveat` in 64 and 32 bit | One start is [several records](/docs/sources/linux-macos#auditd-records), which your collector has to join |
| 2 | Watches on files that attackers change | Changes made inside a shell start no program. [auditd for daily use](/docs/labs/auditd) has a list |

## macOS

Apple's Endpoint Security events cover both logs. Process starts matched most of the tests, new files added a few more, and the program that reads them needs Full Disk Access but no kernel extension.

## Check that it arrives

Once you've chosen your sources, check that a record makes it all the way from the machine to a search in your SIEM. If you skip that step, you may have trouble telling a quiet rule from one whose events aren't arriving.

```mermaid [One harmless event per log]
flowchart TD
  A[Do one harmless thing] --> B[Find its event in the SIEM]
  B --> C[Check the fields your rules read]
  C --> D[Alert when the machine goes quiet]
```

<Cards>
<Card href="/docs/data-quality/validation">Searches for empty fields and silent sources.</Card>
<Card href="/docs/coverage/log-costs">Choose which logs to index and which to archive.</Card>
</Cards>
