---
icon: tune
title: Baselining to a standard
description: Stack-count a rare behaviour across your fleet, approve what is normal in a filter file, and alert on the rest.
badges: ["filters", "baselines", "hunting", "OriginalFileName"]
---

A rule that's quiet in one organisation can page you every hour in another, because each fleet runs different software. Rather than guess at exclusions, you'll measure what normal looks like in your fleet, approve it in a filter file, and alert on the rest.

> [!TIP] Do this
> 1. Pick a behaviour that is rare and attacker-shaped, such as `rundll32.exe` started with no arguments.
> 2. Stack-count it across the fleet by a key the attacker cannot write: full path in an admin-only folder, account, signer.
> 3. Put each approved entry in a [filter file](/docs/pipelines/filters) with an `author`, a `date` and a review date.
> 4. Alert on events outside the filter at `high`. Review the filter when the date passes or the golden image changes.

A baseline rule makes no claim about which tool the attacker uses. It says "this behaviour, from anything other than the approved set", so it fires on a new loader, a renamed beacon or an autonomous agent that improvises its own tooling. That puts it near the top of the [Pyramid of Pain](/docs/method). You'll spend most of your effort deciding what belongs in the approved set, and the rest of this page is about that decision.

## Breadth of a rule

Before you baseline anything, decide how broad the rule should be. Every rule sits somewhere between suspicious and clearly malicious behaviour.

<div class="not-prose my-6 text-sm">
  <div class="flex h-3 w-full overflow-hidden rounded-sm border border-border">
    <div class="w-1/3 bg-muted"></div>
    <div class="w-1/3 bg-muted-foreground/40"></div>
    <div class="w-1/3 bg-foreground/80"></div>
  </div>
  <div class="mt-2 grid grid-cols-3 gap-4">
    <div><div><span class="font-semibold">Suspicious:</span> <span class="text-muted-foreground">rundll32 with no arguments. Wide coverage, needs a baseline.</span></div></div>
    <div class="text-center"><div><span class="font-semibold">Unusual:</span> <span class="text-muted-foreground">rundll32 from a user-writable parent. Fewer hits, some gaps.</span></div></div>
    <div class="text-right"><div><span class="font-semibold">Malicious:</span> <span class="text-muted-foreground">A known beacon's DLL export. Precise, easy to evade.</span></div></div>
  </div>
</div>

If your rule targets only clearly malicious behaviour, it misses attacks, because it's too precise to catch the next variant. A rule on suspicious behaviour catches more of them, at the cost of starting out noisy, so every technique forces you to choose how wide to cast the net.

You're better off starting wide. With a baseline and some tuning, your suspicious-behaviour rule can still end up with few false positives and high confidence, and the rest of this page walks you through that tuning on one rule.

## Finding the behaviour

> [!NOTE] What rundll32.exe does
> `rundll32.exe` is a Windows binary that loads a DLL and calls the export named on its command line, as in `rundll32.exe shell32.dll,Control_RunDLL desk.cpl`. Windows and many legitimate applications use it now and then. Attackers abuse it too, because it is signed by Microsoft and present on every host ([T1218.011](https://attack.mitre.org/techniques/T1218/011/)).

The behaviour you'll baseline is `rundll32.exe` started with no arguments. It does nothing useful that way, which is why process injection frameworks spawn it as a sacrificial process. SigmaHQ's [Rundll32 Execution Without CommandLine Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) ties it to Cobalt Strike, and Splunk ships the same idea as [Suspicious Rundll32 no Command Line Arguments](https://github.com/splunk/security_content/blob/develop/detections/endpoint/suspicious_rundll32_no_command_line_arguments.yml).

Some legitimate software does start it this way, so the rule needs a baseline before it can page anyone, and the baseline comes from a hunt you run before writing the alert. Each SIEM's tuning page shows how to run one in [Splunk](/docs/splunk/tuning#hunting-in-splunk), [Sentinel](/docs/sentinel#filters-or-watchlists) and [Elastic](/docs/elastic/tuning#hunting-with-esql). The hand-written SPL below stacks by parent and counts hosts.

```spl
index=sysmon EventCode=1 OriginalFileName=RUNDLL32.EXE
  (CommandLine="*rundll32.exe" OR CommandLine="*rundll32.exe\"" OR CommandLine="*rundll32")
| stats count dc(host) AS hosts values(User) AS users BY ParentImage
| sort - hosts
```

On a 4,000-host fleet the result might look like this (the numbers are illustrative).

| ParentImage | Hosts | Users | Verdict |
| --- | --- | --- | --- |
| `C:\Program Files\Contoso\Updater\updater.exe` | 3,912 | `NT AUTHORITY\SYSTEM` | Approve |
| `C:\ProgramData\Contoso\Updater\updater.exe` | 2 | `NT AUTHORITY\SYSTEM` | Investigate |
| `C:\Users\Public\updater.exe` | 1 | `CONTOSO\alice` | Investigate |

The top row is the updater doing its job, and the long tail is where the incidents are. You should triage any entry seen on one or two hosts before you approve it, however benign its name sounds.

## Approving by process name

Your obvious first attempt approves the updater by name. The rule keys on `OriginalFileName` as well as `Image`, so a renamed copy of rundll32 still matches ([renamed binaries](/docs/deeper/renamed) covers why).

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="10-14"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\Users\\Public\\updater.exe", "User": "CONTOSO\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\Windows\\SysWOW64\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\"C:\\Windows\\SysWOW64\\rundll32.exe\"", "ParentImage": "C:\\Program Files\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\Windows\\explorer.exe", "User": "CONTOSO\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\ProgramData\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"}
]
```
```yaml filter focus="9-11"
title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage|endswith: '\updater.exe'
  condition: not selection
```

Only two of four events behave as expected. Both long-tail entries from the hunt pass the filter, because anyone can name a file `updater.exe` and put it anywhere. Before reading on, try to fix the filter so that only the approved row is excluded. Open the block in the [Studio](/) if you want to edit the filter next to the events.

## Approving by path and account

You fix it by pinning the full path and the account. `C:\Program Files` needs administrator rights to write, and `NT AUTHORITY\SYSTEM` needs elevation, so the attacker has to win both before the exclusion helps them. `C:\ProgramData` is writable by standard users by default, which is why the second row in the hunt stays an alert.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="2"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\Users\\Public\\updater.exe", "User": "CONTOSO\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\Windows\\SysWOW64\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\"C:\\Windows\\SysWOW64\\rundll32.exe\"", "ParentImage": "C:\\Program Files\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\Windows\\explorer.exe", "User": "CONTOSO\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\ProgramData\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"}
]
```
```yaml filter focus="2-4,11-13"
title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
# review-by: 2027-06-18, or at the next golden image release
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage: 'C:\Program Files\Contoso\Updater\updater.exe'
    User: 'NT AUTHORITY\SYSTEM'
  condition: not selection
```

All four events now behave as expected. It's worth comparing the tabs, because Kusto splits the account into `AccountName` and `AccountDomain` and ES|QL lowers both sides of each comparison with `to_lower`. A baseline value that matches in one SIEM can miss in another, so check it against real events on each platform before you trust it.

If your EDR (endpoint detection and response) records the parent's code signer, add it as a third field. A signer is the strongest key you can baseline on, because matching it takes a stolen certificate.

## Choosing the key

The updater example generalises. Whether a filter holds depends on the key it uses, and you can score that key the way [Scoring rules](/docs/method#scoring-rules) scores any field, by how hard the value is for the attacker to produce.

| Key | Stable across the fleet | Attacker can produce it |
| --- | --- | --- |
| `CommandLine` | No: GUIDs, temp paths, versions | Yes, they write it |
| Process name | Yes | Yes, rename the file |
| Path under `AppData`, `ProgramData`, `Temp`, `Users\Public` | Mostly | Yes, standard user |
| Path under `Program Files` or `Windows` | Yes | Needs administrator |
| `OriginalFileName` | Yes, survives renaming | Needs an edited or different binary |
| Account (`SYSTEM`, a service account) | Yes | Needs elevation or the credential |
| Code signer | Yes | Needs a stolen certificate |

Combine one stable key with one the attacker can't produce. You'll want to avoid unstable keys, such as a command line with a GUID in it, as they tempt the next engineer to widen the entry with `contains` or a wildcard, and that widened entry becomes the gap.

> [!FIELD] SigmaHQ, 2023
> The [SigmaHQ rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) for this behaviour excludes any parent whose path contains `\AppData\Local\`. That matched someone's fleet, and it also excludes every dropper a standard user can write. Replace shared exclusions like this with your own baseline.

## Exclusions attackers can match

These three patterns turn up in shared rules and in our own history, and each one fails for the same reason, because the attacker controls the value.

| Exclusion | Why it fails | Use instead |
| --- | --- | --- |
| `ParentImage\|contains: '\AppData\Local\'` | Any user can write there | Full path, plus account or signer |
| `CommandLine\|contains: '--update'` | The attacker adds the string | Parent and account |
| `ParentImage\|endswith: '\updater.exe'` | Any file can have that name | Full path in an admin-only folder |

## Baselining a compromised fleet

A stack count approves whatever is already running. If an intruder has been on two hosts for a month, their parent process is in the hunt, and approving the whole list approves them too. So triage every row below a host threshold you choose, such as 1% of the fleet, before it enters the filter, and don't generate the filter from a query without a person reading it.

Your baseline also goes stale over time. A new golden image, an upgraded agent in a versioned folder or a new EDR changes the paths, and the old entries then exclude nothing while the new ones alert. Rerun the hunt when the image changes or the review date passes, and diff the result against the filter in a pull request. The `author` and `date` fields tell you who to ask.

Run the hunt over at least 35 days. Patch Tuesday, month-end finance jobs and monthly agent updates show up once in a 30-day window, and a 7-day hunt leaves them out, so they alert in week two and someone widens the filter in a hurry. Splunk's [PEAK baseline hunting](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting) write-up also suggests grouping similar systems, such as desktops and application servers, and baselining each group separately. A parent that's normal on 40 build servers is worth an alert on a finance laptop, so you should add the host group to the filter entry next to the path.

For behaviours too common to list by hand, you'll want to score first-seen values statistically instead, as [anomaly scoring](/docs/method/anomaly-scoring) does. For rare behaviours like this one, you're better off with the explicit list, since it's short enough to review and anything missing from it alerts.

## References

- [SigmaHQ: Rundll32 Execution Without CommandLine Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [SigmaHQ: Rundll32 Execution Without Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_without_parameters.yml)
- [Splunk: Suspicious Rundll32 no Command Line Arguments](https://github.com/splunk/security_content/blob/develop/detections/endpoint/suspicious_rundll32_no_command_line_arguments.yml)
- [Splunk: Rundll32 with no Command Line Arguments with Network](https://github.com/splunk/security_content/blob/develop/detections/endpoint/rundll32_with_no_command_line_arguments_with_network.yml)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [ATT&CK T1218.011: Rundll32](https://attack.mitre.org/techniques/T1218/011/)
- [Splunk: Baseline Hunting with the PEAK Framework](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting)
- [Splunk: Introducing the PEAK Threat Hunting Framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework)
