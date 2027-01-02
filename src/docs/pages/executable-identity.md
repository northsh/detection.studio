---
icon: shield
title: Executable identity
description: Decide which program an event is about from its name, path, version resource, signature, hash or behaviour, and know which of those an attacker writes.
---

A filename can be a useful way to find a program and a poor reason to trust it. If someone renames a tool, a rule that looks for its usual name can miss it. If they give it the name of your endpoint sensor, an exception written for the sensor might hide it too.

The difference comes down to what you're asking the event to tell you. To find possible copies, you might start with the filename. Before you exclude one of them, look for evidence that the program really is the one you installed. We'll use the sensor example to compare the path with other clues, such as who signed the file.

## An exclusion by name

Endpoint detection and response (EDR) sensors routinely open LSASS. If your rule flags any process that reads its memory, you'll need a way to recognise the sensor. Look at which events the exclusion for Contoso's sensor removes below.

```sigma live exercise focus="10-11"
title: LSASS opened for memory read
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess: '0x1010'
  filter_main_edr:
    SourceImage|endswith: '\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
```
```json events
[
  {"_expect": true, "_note": "Mimikatz renamed to contoso-sensor.exe and run from Public reads LSASS", "SourceImage": "C:\\Users\\Public\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown wuauhelper.exe in Public reads LSASS", "SourceImage": "C:\\Users\\Public\\wuauhelper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": false, "_note": "The Contoso EDR sensor reads LSASS from its install folder", "SourceImage": "C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"}
]
```

The renamed Mimikatz shows as **Missed**. Before reading on, try to change the filter so that only the real sensor is excluded. Look at which part of `SourceImage` the attacker could not write as a standard user.

## Excluding by full path

> [!SUCCESS]- Show the answer
> The fix compares the whole path. Writing to `C:\Program Files` needs administrator rights. An attacker with those rights on the host has easier ways past this rule than a rename.

```sigma live focus="10-11"
title: LSASS opened for memory read
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess: '0x1010'
  filter_main_edr:
    SourceImage: 'C:\Program Files\Contoso\EDR\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
```
```json events
[
  {"_expect": true, "_note": "Mimikatz renamed to contoso-sensor.exe and run from Public reads LSASS", "SourceImage": "C:\\Users\\Public\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown wuauhelper.exe in Public reads LSASS", "SourceImage": "C:\\Users\\Public\\wuauhelper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": false, "_note": "The Contoso EDR sensor reads LSASS from its install folder", "SourceImage": "C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"}
]
```

An exact path breaks when the vendor moves its install folder, which is the cost you accept for an exclusion that can't be reached from a download folder. Keep the exclusion in a [filter file](/docs/filtering) with an owner, so the person who upgrades the sensor knows the filter exists.

## Choosing the key

Compare how often each field changes across your fleet and whether someone running code on the host could supply the same value.

| Key | Stable across the fleet | Attacker can produce it |
| --- | --- | --- |
| `CommandLine` | No, GUIDs, temp paths, versions | Yes, they write it |
| Process name | Yes | Yes, rename the file |
| Path under `AppData`, `ProgramData`, `Temp`, `Users\Public` | Mostly | Yes, standard user |
| Path under `Program Files` or `Windows` | Yes | Needs administrator |
| `OriginalFileName` | Yes, survives renaming | Needs an edited or different binary |
| Account (`SYSTEM`, a service account) | Yes | Needs elevation or the credential |
| Code signer | Yes | Needs a stolen certificate |

For an exclusion, try pairing a value that stays stable across the fleet with one that's difficult for an ordinary user to reproduce. If the first value changes often, it's tempting to loosen the match with `contains`. Look at which directories that admits in SigmaHQ's rule below.

```yaml [proc_creation_win_rundll32_no_params.yml]
    filter:
        ParentImage|contains:
            - '\AppData\Local\'
            - '\Microsoft\Edge\'
```

Any user can write under `\AppData\Local\`, so a beacon started from there passes this filter. [Filtering false positives](/docs/filtering) applies the same pairing to filter files.

## Identity signals compared

Not every sensor records each signal, so check the Sysmon or Defender XDR column before you key a rule on one.

| Signal | Sysmon | Defender XDR | Attacker controls | Breaks when |
| --- | --- | --- | --- | --- |
| File name | `Image` (event 1) | `FileName` | Yes, any user can rename a file | The file is renamed |
| Folder | `Image` | `FolderPath` | Writable folders | The vendor changes its install path |
| `OriginalFileName` | Event 1 | `ProcessVersionInfoOriginalFileName` | Their own binaries | A legitimate binary has no version resource |
| Signer | Events 6 and 7 only | `DeviceFileCertificateInfo` | A stolen or bought certificate | The vendor rotates its certificate |
| Hash | `Hashes` | `SHA1`, `SHA256`, `MD5` | Yes, one changed byte | Every update |
| Behaviour | Events 3, 10, 11 and others | Several `Device*` tables | Only by changing what the tool does | The technique changes |

A rule that depends on `OriginalFileName`, a signer or a hash needs Sysmon or an EDR underneath it. Windows Security event 4688 records the path in `NewProcessName`, and none of the other signals in this list. [Field availability](/docs/field-availability) shows what such a rule does on a source without the field.

## Names and paths

The file name is the cheapest signal to forge, and it's still the one most rules start with, because every source records it. Use it to select candidate events, and don't treat it as the only reason to trust one. The folder is stronger when it needs privileges to write, so the exclusion above works and a `contains: '\System32\'` check doesn't. [Fake system processes](/docs/deeper/masquerading) shows that attack, a `System32` folder created under `C:\Users\Public`.

On Linux the name is weaker still. The kernel's process name (`comm`) holds 15 characters and a process can change it with `prctl`, and `exec -a` sets `argv[0]` to anything. Prefer the executable path the kernel records, such as auditd's `exe=` field, which follows the real file.

## Original file name

<Flow title="A renamed rundll32.exe in Sysmon event 1" :steps="[
  { label: 'copy rundll32.exe C:\\Users\\Public\\svc.exe', kind: 'action', sub: 'run by a standard user' },
  { label: 'Fields on the next process event', kind: 'event', via: 'svc.exe starts', branches: [
    { label: 'Image', kind: 'field', sub: 'C:\\Users\\Public\\svc.exe, changed' },
    { label: 'OriginalFileName', kind: 'field', sub: 'RUNDLL32.EXE, unchanged', accent: true },
    { label: 'Hashes', kind: 'field', sub: 'unchanged until a byte is appended' },
  ] },
]" />

Windows binaries carry a version resource with the name the developer gave the file, and renaming the file leaves it unchanged. `Image|endswith: '\rundll32.exe'` or `OriginalFileName: 'RUNDLL32.EXE'` catches the tool under any name, and [Renamed binaries](/docs/deeper/renamed) builds rules on that pairing. The resource proves nothing about attacker tools, which can copy any version information they like, as the Solorigate loaders did with details taken from real Windows files, so trust it only for a file whose signer you also trust.

## Signatures

A valid Microsoft signature tells you who built the file, not what it is being used for. `certutil.exe`, `rundll32.exe` and `mshta.exe` are signed by Microsoft and appear in most intrusions, and the drivers on the [vulnerable driver page](/docs/deeper/byovd) carry valid vendor signatures. Signers work best as exclusions for third-party software, keyed together with a path. Sysmon's process creation event has no signature field, so a signer check on process events needs an EDR table or a join to image load events.

## Hashes

A hash can identify one exact build. That's useful when you're checking a threat report or maintaining an allowlist for software the vendor rarely updates. Even appending one byte changes the hash.

Consider what happens if you use a hash to exclude a Microsoft binary. The next cumulative update that replaces it can bring the alert back across the fleet, leaving the team to review the new build while the queue fills up.

## Observed behaviour

Behaviour is the hardest signal to forge, because changing it means changing the tool. An LSASS read with `0x1010`, an outbound connection from `certutil.exe` or a write to a Run key is the same event whatever the file is called. The LSASS rule above selects by behaviour first and uses identity only to exclude known software, which is the order to keep for every process rule, in Sigma, SPL or a vendor's custom detection editor.

<Cards>
<Card href="/docs/behaviour">Rules built on what a program does.</Card>
<Card href="/docs/process-relationships">Parent and ancestry signals.</Card>
</Cards>

## References

- [Microsoft: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft: DeviceFileCertificateInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- [Microsoft: Event 4688, a new process has been created](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [MITRE ATT&CK: Masquerading (T1036)](https://attack.mitre.org/techniques/T1036/)
- [SigmaHQ: Rundll32 Execution Without Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [Linux man page: prctl(2)](https://man7.org/linux/man-pages/man2/prctl.2.html)
