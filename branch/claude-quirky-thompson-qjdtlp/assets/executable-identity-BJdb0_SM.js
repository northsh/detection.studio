var e=`---
icon: shield
title: Executable identity
description: Decide which program an event is about from its name, path, version resource, signature, hash or behaviour, and know which of those an attacker writes.
---

Every process rule names a program, and every exclusion trusts one. An event offers several answers to "which program is this", from the file name to the code signer, and they differ in how often they change and in who can forge them. A rule keyed on the wrong one fails in one of two ways: it misses the attacker's renamed copy, or it excludes the attacker's binary along with the vendor's.

## An exclusion by name

The rule below flags any process that opens LSASS with the rights to read its memory, and it excludes the endpoint detection and response (EDR) sensor that does so legitimately.

\`\`\`sigma live exercise targets="splunk,esql,kusto@microsoft_xdr" focus="10-11"
title: LSASS opened for memory read
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess: '0x1010'
  filter_main_edr:
    SourceImage|endswith: '\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Mimikatz renamed to contoso-sensor.exe and run from Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown wuauhelper.exe in Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": false, "_note": "The Contoso EDR sensor reads LSASS from its install folder", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"}
]
\`\`\`

The renamed Mimikatz shows as **Missed**. Before reading on, try to change the filter so that only the real sensor is excluded. Look at which part of \`SourceImage\` the attacker could not write as a standard user.

## Excluding by full path

The fix compares the whole path. Writing to \`C:\\Program Files\` needs administrator rights. An attacker with those rights on the host has easier ways past this rule than a rename.

\`\`\`sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="10-11"
title: LSASS opened for memory read
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess: '0x1010'
  filter_main_edr:
    SourceImage: 'C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Mimikatz renamed to contoso-sensor.exe and run from Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown wuauhelper.exe in Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": false, "_note": "The Contoso EDR sensor reads LSASS from its install folder", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"}
]
\`\`\`

An exact path breaks when the vendor moves its install folder, which is the cost you accept for an exclusion that can't be reached from a download folder. Keep the exclusion in a [filter file](/docs/filtering) with an owner, so the person who upgrades the sensor knows the filter exists.

## Choosing the key

Every selection and every exclusion rests on a field. Some fields are stable across the fleet, and some can be produced by anyone who runs code on the host.

| Key | Stable across the fleet | Attacker can produce it |
| --- | --- | --- |
| \`CommandLine\` | No, GUIDs, temp paths, versions | Yes, they write it |
| Process name | Yes | Yes, rename the file |
| Path under \`AppData\`, \`ProgramData\`, \`Temp\`, \`Users\\Public\` | Mostly | Yes, standard user |
| Path under \`Program Files\` or \`Windows\` | Yes | Needs administrator |
| \`OriginalFileName\` | Yes, survives renaming | Needs an edited or different binary |
| Account (\`SYSTEM\`, a service account) | Yes | Needs elevation or the credential |
| Code signer | Yes | Needs a stolen certificate |

A filter key pairs one stable column with one the attacker can't produce. Unstable keys get widened with \`contains\`, and SigmaHQ's own rule shows the gap that leaves.

\`\`\`yaml [proc_creation_win_rundll32_no_params.yml]
    filter:
        ParentImage|contains:
            - '\\AppData\\Local\\'
            - '\\Microsoft\\Edge\\'
\`\`\`

Any user can write under \`\\AppData\\Local\\\`, so a beacon started from there passes this filter. [Filtering false positives](/docs/filtering) applies the same pairing to filter files.

## Identity signals compared

Each signal comes from a different part of the operating system, and not every sensor records it.

| Signal | Sysmon | Defender XDR | Attacker controls | Breaks when |
| --- | --- | --- | --- | --- |
| File name | \`Image\` (event 1) | \`FileName\` | Yes, any user can rename a file | The file is renamed |
| Folder | \`Image\` | \`FolderPath\` | Writable folders | The vendor changes its install path |
| \`OriginalFileName\` | Event 1 | \`ProcessVersionInfoOriginalFileName\` | Their own binaries | A legitimate binary has no version resource |
| Signer | Events 6 and 7 only | \`DeviceFileCertificateInfo\` | A stolen or bought certificate | The vendor rotates its certificate |
| Hash | \`Hashes\` | \`SHA1\`, \`SHA256\`, \`MD5\` | Yes, one changed byte | Every update |
| Behaviour | Events 3, 10, 11 and others | Several \`Device*\` tables | Only by changing what the tool does | The technique changes |

Windows Security event 4688 records the path in \`NewProcessName\`, and none of the other signals in this list. A rule that depends on \`OriginalFileName\`, a signer or a hash needs Sysmon or an EDR underneath it, and [Field availability](/docs/field-availability) shows what such a rule does on a source without the field.

## Names and paths

The file name is the cheapest signal to forge, and it's still the one most rules start with, because every source records it. Use it to select candidate events, and don't treat it as the only reason to trust one. The folder is stronger when it needs privileges to write, so the exclusion above works and a \`contains: '\\System32\\'\` check doesn't. [Fake system processes](/docs/deeper/masquerading) shows that attack, a \`System32\` folder created under \`C:\\Users\\Public\`.

On Linux the name is weaker still. The kernel's process name (\`comm\`) holds 15 characters and a process can change it with \`prctl\`, and \`exec -a\` sets \`argv[0]\` to anything. Prefer the executable path the kernel records, such as auditd's \`exe=\` field, which follows the real file.

## Original file name

<Flow title="A renamed rundll32.exe in Sysmon event 1" :steps="[
  { label: 'copy rundll32.exe C:\\\\Users\\\\Public\\\\svc.exe', kind: 'action', sub: 'run by a standard user' },
  { label: 'Fields on the next process event', kind: 'event', via: 'svc.exe starts', branches: [
    { label: 'Image', kind: 'field', sub: 'C:\\\\Users\\\\Public\\\\svc.exe, changed' },
    { label: 'OriginalFileName', kind: 'field', sub: 'RUNDLL32.EXE, unchanged', accent: true },
    { label: 'Hashes', kind: 'field', sub: 'unchanged until a byte is appended' },
  ] },
]" />

Windows binaries carry a version resource with the name the developer gave the file, and renaming the file leaves it unchanged. \`Image|endswith: '\\rundll32.exe'\` or \`OriginalFileName: 'RUNDLL32.EXE'\` catches the tool under any name, and [Renamed binaries](/docs/deeper/renamed) builds rules on that pairing. The resource proves nothing about attacker tools, which can copy any version information they like, as the Solorigate loaders did with details taken from real Windows files, so trust it only for a file whose signer you also trust.

## Signatures

A valid Microsoft signature tells you who built the file, not what it is being used for. \`certutil.exe\`, \`rundll32.exe\` and \`mshta.exe\` are signed by Microsoft and appear in most intrusions, and the drivers on the [vulnerable driver page](/docs/deeper/byovd) carry valid vendor signatures. Signers work best as exclusions for third-party software, keyed together with a path. Sysmon's process creation event has no signature field, so a signer check on process events needs an EDR table or a join to image load events.

## Hashes

Each hash names one exact build. Windows updates change the hash of every binary they replace, and an attacker changes theirs by appending one byte. Hashes belong in threat intelligence matching and in allowlists for files the vendor rarely updates. Don't exclude a Microsoft binary by hash, because the next cumulative update brings the alert back on every host at once, and the team that owns the exclusion then rewrites it under pressure from a queue full of alerts.

## Observed behaviour

Behaviour is the hardest signal to forge. Changing it means changing the tool. An LSASS read with \`0x1010\`, an outbound connection from \`certutil.exe\` or a write to a Run key is the same event whatever the file is called. The LSASS rule above selects by behaviour first and uses identity only to exclude known software, which is the order to keep for every process rule, in Sigma, SPL or a vendor's custom detection editor. [Behavioural detection](/docs/behaviour) builds on that, and [Process relationships](/docs/process-relationships) covers the parent and ancestry signals.

## References

- [Microsoft: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft: DeviceFileCertificateInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- [Microsoft: Event 4688, a new process has been created](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [MITRE ATT&CK: Masquerading (T1036)](https://attack.mitre.org/techniques/T1036/)
- [SigmaHQ: Rundll32 Execution Without Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [Linux man page: prctl(2)](https://man7.org/linux/man-pages/man2/prctl.2.html)
`;export{e as default};
//# sourceMappingURL=executable-identity-BJdb0_SM.js.map