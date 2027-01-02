var e=`---
icon: windows
title: Process relationships
description: Read parent and child fields for what they record, anchor rules on the first hop from a suspicious parent, and know where one relationship stops telling the truth.
badges: ["process_creation", "ParentImage"]
---

> [!TIP] Page summary
> - Anchor a parent-child rule on the first process the suspicious parent starts, and accept a shell whose command line names the tool as well as the tool itself.
> - Join processes on \`ProcessGuid\` or a PID plus its start time. A bare PID can name two different processes within an hour.
> - Write a separate rule for each brokered launch route (WMI, DCOM, scheduled tasks), because each one hands the payload a different parent.

A process creation event names the process that created the child. If a different process asked for the work, a rule that looks for it in the parent field can miss the activity.

In Sysmon event 1, compare the child's \`Image\`, \`CommandLine\` and \`ProcessGuid\` with the parent's \`ParentImage\`, \`ParentCommandLine\` and \`ParentProcessGuid\`. Windows Security event 4688 gives you less to work with. Look for the creator's name in \`ParentProcessName\` (shown as Creator Process Name, available only on Windows 10 and Server 2016 or later) and its ID in \`ProcessId\`.

## A rule that misses one hop

A rule that looks for \`w3wp.exe\` starting a reconnaissance tool directly misses most web shells. They usually run the tool through \`cmd.exe /c\`. The direct relationship is tempting because web shells on Internet Information Services (IIS) run inside \`w3wp.exe\`, the application pool worker.

<Flow title="Web shell process chain in Sysmon event 1" :steps="[
  { label: 'w3wp.exe', kind: 'process', sub: 'IIS application pool, runs the web shell' },
  { label: 'cmd.exe', kind: 'process', sub: 'cmd.exe /c whoami', via: 'creates' },
  { label: 'whoami.exe', kind: 'process', sub: 'the event the rule reads', via: 'creates', accent: true },
]" />

\`\`\`sigma live exercise focus="7-13"
title: IIS worker starts a reconnaissance tool
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\\w3wp.exe'
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\net.exe'
      - '\\net1.exe'
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A .NET web shell starts whoami directly with Process.Start", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A China Chopper style web shell runs whoami through cmd /c", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]"},
  {"_expect": false, "_note": "The second hop of the same command, which only shows cmd as the parent", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "The web shell asks PowerShell to list domain controllers with nltest", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -nop -c \\"nltest /dclist:contoso.com\\""},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request, so w3wp starts the C# compiler", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe", "CommandLine": "\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe\\" /noconfig /fullpaths @\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\Temporary ASP.NET Files\\\\root\\\\5f2a\\\\9c1b\\\\x4kq2.cmdline\\""},
  {"_expect": false, "_note": "An administrator runs whoami in an interactive console", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "\\"C:\\\\Windows\\\\system32\\\\cmd.exe\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /groups"}
]
\`\`\`

Only the direct launch of \`whoami.exe\` matches. The \`cmd.exe /c\` command produces two events. Neither has both \`w3wp.exe\` and \`whoami.exe\` in it. Before reading on, try to change the rule so the \`cmd.exe\` and PowerShell launches match while the compiler and the administrator's console stay quiet.

## Matching the first hop

> [!SUCCESS]- Show the answer
> The event that carries the suspicious parent is the first one, where \`w3wp.exe\` starts \`cmd.exe\` or \`powershell.exe\`. That event's \`CommandLine\` holds the whole command the shell was asked to run, so the rule can match the tool by name there. The second hop, \`cmd.exe\` starting \`whoami.exe\`, is the same thing administrators do all day, and the rule leaves it alone.

\`\`\`sigma live focus="6-25"
title: IIS worker starts a reconnaissance tool
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith: '\\w3wp.exe'
  selection_tool:
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\net.exe'
      - '\\net1.exe'
  selection_shell:
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - 'whoami'
      - 'nltest'
      - 'systeminfo'
      - 'net user'
      - 'net group'
  condition: selection_parent and (selection_tool or selection_shell)
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A .NET web shell starts whoami directly with Process.Start", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A China Chopper style web shell runs whoami through cmd /c", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]"},
  {"_expect": false, "_note": "The second hop of the same command, which only shows cmd as the parent", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "The web shell asks PowerShell to list domain controllers with nltest", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -nop -c \\"nltest /dclist:contoso.com\\""},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request, so w3wp starts the C# compiler", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe", "CommandLine": "\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe\\" /noconfig /fullpaths @\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\Temporary ASP.NET Files\\\\root\\\\5f2a\\\\9c1b\\\\x4kq2.cmdline\\""},
  {"_expect": false, "_note": "An administrator runs whoami in an interactive console", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "\\"C:\\\\Windows\\\\system32\\\\cmd.exe\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /groups"}
]
\`\`\`

A web shell that writes a script to disk and runs \`cmd.exe /c C:\\inetpub\\temp\\r.bat\` still gets past this rule, because the tool names are inside the batch file. On most IIS servers any shell started by \`w3wp.exe\` is rare enough to alert on by itself. Measure that before adding the command-line list. SigmaHQ's [Suspicious Web Server Child Process Reconnaissance Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_webserver_child_process_recon.yml) is the maintained version, and [Process lineage](/docs/deeper/lineage) applies the same shape to Linux servers, notebooks and agents.

<ProcessTreeExplorer />

## Intermediaries between parent and payload

Windows starts many processes on behalf of another one, and the recorded parent is then the broker instead of the requester. Each route below gives the payload a parent that says nothing about the document, web page or operator that asked for it.

<Flow title="Macro launching through WMI" :steps="[
  { label: 'WINWORD.EXE', kind: 'process', sub: 'macro asks WMI to start a process' },
  { label: 'WmiPrvSE.exe', kind: 'process', sub: 'recorded as ParentImage', via: 'WMI request' },
  { label: 'powershell.exe', kind: 'process', sub: 'the payload', via: 'creates', accent: true },
]" />

| Launch route | Recorded parent of the payload | Evidence of the requester |
| --- | --- | --- |
| \`cmd.exe /c\` or \`start\` | \`cmd.exe\` | The \`cmd.exe\` event, one hop up |
| Console programs | \`conhost.exe\` appears as a child of the console program | None, \`conhost.exe\` is noise in every console tree |
| WMI \`Win32_Process.Create\` | \`WmiPrvSE.exe\` | WMI activity logs, or the caller's network logon for remote WMI |
| Out-of-process COM and DCOM servers | \`svchost.exe -k DcomLaunch\` starts the server, often with \`-Embedding\` | The server's command line, then its children |
| COM \`ShellWindows\` and \`ShellBrowserWindow\` | \`explorer.exe\` | Image loads in the calling process |
| Scheduled tasks | \`svchost.exe\` hosting the Schedule service | Task registration events (4698, task scheduler operational log) |
| Services | \`services.exe\` | Service installation (7045, 4697) |

A rule that excludes \`explorer.exe\` as a parent excludes every double-clicked payload. \`explorer.exe\` is the parent of nearly every program a user starts from the desktop, Start menu or a mounted ISO. As a parent it carries almost no information.

<Cards>
<Card href="/docs/deeper/office-child-processes#office-as-a-parent-process" title="Office as a parent process">The routes red teams use to break an Office parent link.</Card>
<Card href="/docs/deeper/wmi-execution">The rule for children of WmiPrvSE.exe.</Card>
</Cards>

On Linux, \`sh -c\` adds a shell between a server and its payload. A shell can also vanish from the tree. \`bash -c 'curl ...'\` with a single command often replaces itself with \`curl\` through \`exec\`, so no shell process appears in the tree, and a rule that expects \`bash\` as the parent of \`curl\` misses it. A double fork leaves a daemon whose current parent is PID 1 or a subreaper, though the creation event still records the original parent.

## Process IDs and their reuse

A PID names a process only while it runs. Windows reuses PIDs soon after a process exits, so a bare PID join across an hour of events on a busy file server can attach a child to an unrelated process that happened to get the same number. Use the identifier each platform provides for one process start.

| Source | Unique process key | Parent key |
| --- | --- | --- |
| Sysmon | \`ProcessGuid\` | \`ParentProcessGuid\` |
| Windows 4688 | \`NewProcessId\` plus the event time | \`ProcessId\` plus a time window |
| Microsoft Defender for Endpoint | \`ProcessId\` plus \`ProcessCreationTime\` | \`InitiatingProcessId\` plus \`InitiatingProcessCreationTime\` |
| Elastic Defend (ECS) | \`process.entity_id\` | \`process.parent.entity_id\` |

Event 4688 has no GUID, so a join from its data needs the PID and a time window, and it fails when the window is wide. Check what your source provides before writing a correlation.

## Ancestry beyond one hop

Most process events carry one hop of ancestry, and some carry two. Defender XDR's \`DeviceProcessEvents\` adds \`InitiatingProcessParentFileName\`, the grandparent, and Elastic Defend records the chain of ancestor entity IDs in \`process.Ext.ancestry\`. Sysmon gives one hop, plus \`ParentCommandLine\`, which is often enough when the intermediary is a shell that repeats its whole command.

Anything deeper needs a join between events, which a scheduled search can only make when the ancestor's creation event falls inside the search window. \`services.exe\`, \`w3wp.exe\` and long-running agents started days before the alert, so their creation events are outside a one-hour window, and some started at boot before the sensor did and have no creation event in the SIEM. Join on the parent fields the child event already carries, and treat a missing ancestor event as normal for long-lived processes. Sigma [correlation rules](/docs/correlation) can relate two rules' events through \`aliases\`, which map \`ProcessGuid\` in one rule and \`ParentProcessGuid\` in the other to one group-by field.

## Parents that lie

The parent field is set by the process that called \`CreateProcess\`, and the caller can choose it. \`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS\` lets a process name any process it can open as the parent. The User Account Control (UAC) elevation service uses it to make \`explorer.exe\` the parent of an elevated program. Cobalt Strike's \`ppid\` command uses the same attribute, so a payload started from a macro can show \`explorer.exe\` as its parent ([T1134.004](https://attack.mitre.org/techniques/T1134/004/)).

Sysmon and 4688 both record the spoofed parent. A parent-child rule that alerts on \`WINWORD.EXE\` starting \`rundll32.exe\` sees \`explorer.exe\` starting \`rundll32.exe\` instead, which is ordinary. Pair parent-child rules with rules that read the child alone: its path, [executable identity](/docs/executable-identity), command line and network activity.

## Limits of one relationship

A parent-child pair proves which process created another. It doesn't prove which process, document or user asked for it. The requester may be one hop up, behind a broker, outside the search window or replaced by a spoofed parent. Rules that hold up keep the parent condition for the cases where it is honest, and add conditions on the child, such as its signer, original file name or command line, that the attacker can't move into another process.

Test the parent condition and the child condition separately. Your test events should include the direct launch, the \`cmd.exe /c\` launch and the second hop, as the events above do.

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
`;export{e as default};
//# sourceMappingURL=process-relationships-BGtqPmbl.js.map