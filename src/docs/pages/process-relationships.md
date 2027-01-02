---
icon: windows
title: Process relationships
description: Read parent and child fields for what they record, anchor rules on the first hop from a suspicious parent, and know where one relationship stops telling the truth.
badges: ["process_creation", "ParentImage"]
---

> [!TIP] Page summary
> - Anchor a parent-child rule on the first process the suspicious parent starts, and accept a shell whose command line names the tool as well as the tool itself.
> - Join processes on `ProcessGuid` or a PID plus its start time. A bare PID can name two different processes within an hour.
> - Write a separate rule for each brokered launch route (WMI, DCOM, scheduled tasks), because each one hands the payload a different parent.

You're investigating a command on a web server and the process tree shows that a shell started it. That leaves you with much the same picture whether an administrator typed the command or a web application passed it to the shell.

To tell those cases apart, it helps to look one step further back and ask how the shell started. A process creation event usually gives you part of that history. We'll follow a command through the events it produces and look at when the recorded parent can lead you to the wrong conclusion.

In Sysmon event 1, start with the child. Its `Image` and `CommandLine` tell you which program started and what it was asked to do. The `ProcessGuid` identifies that particular instance. Alongside those fields you'll find `ParentImage`, `ParentCommandLine` and `ParentProcessGuid` for the recorded parent.

Windows Security event 4688 gives you less to work with. Look for `ParentProcessName` (shown as Creator Process Name on Windows 10 and Server 2016 or later) and the creator's ID in `ProcessId`.

## A rule that misses one hop

A rule looking for `w3wp.exe` starting a reconnaissance tool directly can miss a launch through `cmd.exe /c`. On Internet Information Services (IIS), the web shell runs inside the application pool worker, `w3wp.exe`, but the command may pass through a shell before the tool starts. Compare the parent and child in each event below with the pair the rule expects.

<Flow title="Web shell process chain in Sysmon event 1" :steps="[
  { label: 'w3wp.exe', kind: 'process', sub: 'IIS application pool, runs the web shell' },
  { label: 'cmd.exe', kind: 'process', sub: 'cmd.exe /c whoami', via: 'creates' },
  { label: 'whoami.exe', kind: 'process', sub: 'the event the rule reads', via: 'creates', accent: true },
]" />

```sigma live exercise focus="7-13"
title: IIS worker starts a reconnaissance tool
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\w3wp.exe'
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\net.exe'
      - '\net1.exe'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "A .NET web shell starts whoami directly with Process.Start", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A China Chopper style web shell runs whoami through cmd /c", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c cd /d \"C:\\inetpub\\wwwroot\\\"&whoami&echo [S]&cd&echo [E]"},
  {"_expect": false, "_note": "The second hop of the same command, which only shows cmd as the parent", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "ParentCommandLine": "cmd.exe /c cd /d \"C:\\inetpub\\wwwroot\\\"&whoami&echo [S]&cd&echo [E]", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "The web shell asks PowerShell to list domain controllers with nltest", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -c \"nltest /dclist:contoso.com\""},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request, so w3wp starts the C# compiler", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe", "CommandLine": "\"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe\" /noconfig /fullpaths @\"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\root\\5f2a\\9c1b\\x4kq2.cmdline\""},
  {"_expect": false, "_note": "An administrator runs whoami in an interactive console", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "ParentCommandLine": "\"C:\\Windows\\system32\\cmd.exe\"", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /groups"}
]
```

Only the direct launch of `whoami.exe` matches. When the worker uses `cmd.exe /c`, you get two events and neither records `w3wp.exe` and `whoami.exe` as the parent and child images in the same event.

Before reading on, try to pick up the `cmd.exe` and PowerShell launches while leaving the compiler and the administrator's console alone.

## Matching the first hop

> [!SUCCESS]- Show the answer
> The event that carries the suspicious parent is the first one, where `w3wp.exe` starts `cmd.exe` or `powershell.exe`. That event's `CommandLine` holds the whole command the shell was asked to run, so the rule can match the tool by name there. The second hop, `cmd.exe` starting `whoami.exe`, is the same thing administrators do all day, and the rule leaves it alone.

```sigma live focus="6-25"
title: IIS worker starts a reconnaissance tool
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith: '\w3wp.exe'
  selection_tool:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\net.exe'
      - '\net1.exe'
  selection_shell:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
    CommandLine|contains:
      - 'whoami'
      - 'nltest'
      - 'systeminfo'
      - 'net user'
      - 'net group'
  condition: selection_parent and (selection_tool or selection_shell)
level: high
```
```json events
[
  {"_expect": true, "_note": "A .NET web shell starts whoami directly with Process.Start", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A China Chopper style web shell runs whoami through cmd /c", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c cd /d \"C:\\inetpub\\wwwroot\\\"&whoami&echo [S]&cd&echo [E]"},
  {"_expect": false, "_note": "The second hop of the same command, which only shows cmd as the parent", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "ParentCommandLine": "cmd.exe /c cd /d \"C:\\inetpub\\wwwroot\\\"&whoami&echo [S]&cd&echo [E]", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "The web shell asks PowerShell to list domain controllers with nltest", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -c \"nltest /dclist:contoso.com\""},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request, so w3wp starts the C# compiler", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "ParentCommandLine": "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ContosoPortal\"", "Image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe", "CommandLine": "\"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe\" /noconfig /fullpaths @\"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\root\\5f2a\\9c1b\\x4kq2.cmdline\""},
  {"_expect": false, "_note": "An administrator runs whoami in an interactive console", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "ParentCommandLine": "\"C:\\Windows\\system32\\cmd.exe\"", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /groups"}
]
```

A web shell that writes a script to disk and runs `cmd.exe /c C:\inetpub\temp\r.bat` still gets past this rule, because the tool names are inside the batch file. Check how often `w3wp.exe` starts a shell on your IIS servers. If that happens rarely enough to warrant an alert, you may be able to leave out the list of tool names and still catch the batch file case. SigmaHQ's [Suspicious Web Server Child Process Reconnaissance Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_webserver_child_process_recon.yml) is the maintained version, and [Process lineage](/docs/deeper/lineage) applies the same shape to Linux servers, notebooks and agents.

<ProcessTreeExplorer />

## Intermediaries between parent and payload

Sometimes following the parent takes you to a Windows service that starts programs on behalf of other processes. The service acts as an intermediary, often called a broker. For each route below, compare the parent you would see in the event with the document, web page or operator that prompted the request.

<Flow title="Macro launching through WMI" :steps="[
  { label: 'WINWORD.EXE', kind: 'process', sub: 'macro asks WMI to start a process' },
  { label: 'WmiPrvSE.exe', kind: 'process', sub: 'recorded as ParentImage', via: 'WMI request' },
  { label: 'powershell.exe', kind: 'process', sub: 'the payload', via: 'creates', accent: true },
]" />

| Launch route | Recorded parent of the payload | Evidence of the requester |
| --- | --- | --- |
| `cmd.exe /c` or `start` | `cmd.exe` | The `cmd.exe` event, one hop up |
| Console programs | `conhost.exe` appears as a child of the console program | None, `conhost.exe` is noise in every console tree |
| WMI `Win32_Process.Create` | `WmiPrvSE.exe` | WMI activity logs, or the caller's network logon for remote WMI |
| Out-of-process COM and DCOM servers | `svchost.exe -k DcomLaunch` starts the server, often with `-Embedding` | The server's command line, then its children |
| COM `ShellWindows` and `ShellBrowserWindow` | `explorer.exe` | Image loads in the calling process |
| Scheduled tasks | `svchost.exe` hosting the Schedule service | Task registration events (4698, task scheduler operational log) |
| Services | `services.exe` | Service installation (7045, 4697) |

Consider what an exclusion for `explorer.exe` would remove. Many programs you start from the desktop, Start menu or a mounted ISO have `explorer.exe` as their parent. A malicious file opened with a double click can have the same parent, which makes the name a poor reason to dismiss the event.

<Cards>
<Card href="/docs/deeper/office-child-processes#office-as-a-parent-process" title="Office as a parent process">The routes red teams use to break an Office parent link.</Card>
<Card href="/docs/deeper/wmi-execution">The rule for children of WmiPrvSE.exe.</Card>
</Cards>

On Linux, `sh -c` adds a shell between a server and its payload. A shell can also vanish from the tree. `bash -c 'curl ...'` with a single command often replaces itself with `curl` through `exec`, so no shell process appears in the tree, and a rule that expects `bash` as the parent of `curl` misses it. A double fork leaves a daemon whose current parent is PID 1 or a subreaper, though the creation event still records the original parent.

## Process IDs and their reuse

To follow the shell back to the web server, you need to find the event for that particular instance of the shell. A process ID (PID) identifies it only while it's running. On a busy Windows file server, the same number can belong to several unrelated processes over the course of an hour. Look for an identifier that the platform assigns to a single process start.

| Source | Unique process key | Parent key |
| --- | --- | --- |
| Sysmon | `ProcessGuid` | `ParentProcessGuid` |
| Windows 4688 | `NewProcessId` plus the event time | `ProcessId` plus a time window |
| Microsoft Defender for Endpoint | `ProcessId` plus `ProcessCreationTime` | `InitiatingProcessId` plus `InitiatingProcessCreationTime` |
| Elastic Defend (ECS) | `process.entity_id` | `process.parent.entity_id` |

Event 4688 has no GUID. If you have to rely on a PID and a time window, check how often the host reuses that number before you decide how far back you can look for a parent without picking up a different process.

## Ancestry beyond one hop

Most process events carry one hop of ancestry, and some carry two. Defender XDR's `DeviceProcessEvents` adds `InitiatingProcessParentFileName`, the grandparent, and Elastic Defend records the chain of ancestor entity IDs in `process.Ext.ancestry`. Sysmon gives one hop, plus `ParentCommandLine`, which is often enough when the intermediary is a shell that repeats its whole command.

If you need to go back further, you'll have to find the earlier events and join them. A scheduled search that looks back an hour may find the child but miss the start of `services.exe`, `w3wp.exe` or an agent that's been running for days. A process started at boot may even predate the sensor.

The child's record can still help. For a service that started before the first event your SIEM still holds, the parent fields on the child's creation event may be the only evidence you can search to establish a link between the two processes.

Where you have both events, Sigma [correlation rules](/docs/correlation) let you use `aliases` to group the parent's `ProcessGuid` with the child's `ParentProcessGuid`.

## Parents that lie

Even a complete chain of events can be misleading. On Windows, the process calling `CreateProcess` can specify another process as the parent through `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`. It needs a handle to that process with permission to create a child.

The User Account Control (UAC) elevation service uses this facility to make `explorer.exe` the parent of an elevated program. Cobalt Strike's `ppid` command can produce a similar relationship, so a program started from a macro can appear under `explorer.exe` in the process tree ([T1134.004](https://attack.mitre.org/techniques/T1134/004/)).

Check which relationship your sensor reports before relying on the parent in Sysmon or event 4688. If it records the selected parent, a rule looking for `WINWORD.EXE` starting `rundll32.exe` may see `explorer.exe` starting `rundll32.exe` instead.

Look for evidence you can check independently of that relationship. The child's path and [executable identity](/docs/executable-identity) help you identify the program, while its command line and network activity can help you work out what it did.

## Limits of one relationship

A parent-child pair establishes which relationship your source recorded. On its own it may tell you very little about who requested the work, especially if a broker handled the request, an earlier event fell outside the search window or the caller selected a different parent.

Keep the parent condition where it helps distinguish routine activity. To see what you could still detect if that relationship changed, look at the child's signer, original file name and command line.

Test those conditions separately. In the web server example, keep the direct launch, the `cmd.exe /c` launch and the second hop in the test set so you can see which event each part of the rule picks up.

<Cards>
<Card href="/docs/testing">Keep those events next to the rule.</Card>
</Cards>

## References

- [Microsoft Sysinternals: Sysmon event 1](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
- [Microsoft: 4688 A new process has been created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
- [Microsoft: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft: UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [MITRE ATT&CK: Parent PID Spoofing](https://attack.mitre.org/techniques/T1134/004/)
- [SigmaHQ: Suspicious Web Server Child Process Reconnaissance Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_webserver_child_process_recon.yml)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
