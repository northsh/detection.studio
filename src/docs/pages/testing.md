---
icon: test
title: Testing rules
description: Prove that a rule catches the attack and ignores normal activity.
---

A rule that converts without errors is not yet a rule you can trust. It can miss the attack because a field has a different name in your SIEM, or it can fire every hour on a management tool that does the same thing for legitimate reasons.

Both problems are easy to find while you write the rule and hard to find once it is deployed. By then the first sign is a missed incident, or an analyst who has learned to ignore the alert. The way to catch them early is to test every rule with two kinds of event: events it must match, and events it must ignore.

## True and false positives

The rule below looks for PowerShell started with an encoded command. Administrators and management tools use encoded commands too, so the test events include an attack, a legitimate tool and an unrelated PowerShell run.

```sigma live targets="splunk,esql,kusto@microsoft_xdr"
title: Encoded PowerShell
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
    CommandLine|contains|windash:
      - ' -enc '
      - ' -encodedcommand '
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "attack", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
  {"_expect": false, "_note": "config manager", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Program Files\\SCCM\\CcmExec.exe", "CommandLine": "powershell -NonInteractive -enc JABzAD0AJwBpAG4AdgBlAG4AdABvAHIAeQAnAA=="},
  {"_expect": false, "_note": "script file", "Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "ParentImage": "C:\\Windows\\explorer.exe", "CommandLine": "pwsh -File build.ps1"}
]
```

The first event is the attack: PowerShell started from `cmd.exe` with a hidden window and an encoded script. The third runs a script file with `pwsh` and no encoded command, and the rule ignores it as it should.

The second event is the problem. It comes from a configuration manager (`CcmExec.exe`), which runs encoded commands every hour as part of its normal work, and the rule matches it just as it matches the attack. It is marked as an event the rule must ignore, so it shows in red and the bar stops short of complete.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Volt Typhoon relied almost entirely on built-in tools, and Microsoft's write-up shows its [LSASS dump command encoded in Base64](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/). Encoding hides the payload from string matches, which is why the encoding itself is worth a rule, and why that rule needs good exclusions to survive.

Before reading on, try to make the bar complete. The attack and the configuration manager both run PowerShell with `-enc`, so the command line cannot tell them apart. Look at the other fields in the second event for something the attacker's event does not share.

> [!WARNING] PowerShell accepts short switches
> PowerShell matches any unambiguous prefix of a parameter name, and `pwsh` [documents `-e` and `-ec`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh) as aliases of `-EncodedCommand`. A rule that lists only `-enc` and `-encodedcommand` misses those forms. The SigmaHQ rule [Suspicious Execution of Powershell with Base64](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_encode.yml) lists `-e`, `-en`, `-enc`, `-enco` and `-ec`, then filters out `-Encoding`.

## Exclusions in the rule

When a known tool causes false positives, the usual fix is an exclusion inside the rule. Sigma has no special syntax for this: an exclusion is an ordinary selection that the condition negates.

The SigmaHQ convention is to name these selections `filter_*` and keep them next to the selection they tune, so a reviewer sees in one place what the rule matches and what it skips. The condition `selection and not 1 of filter_*` also covers any filter added later, so tuning the rule does not mean editing the condition.

```sigma live targets="splunk,esql,kusto@microsoft_xdr"
title: Encoded PowerShell
name: encoded-powershell
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
    CommandLine|contains|windash:
      - ' -enc '
      - ' -encodedcommand '
  filter_sccm:
    ParentImage: 'C:\Program Files\SCCM\CcmExec.exe'
  condition: selection and not 1 of filter_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "attack", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
  {"_expect": false, "_note": "config manager", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Program Files\\SCCM\\CcmExec.exe", "CommandLine": "powershell -NonInteractive -enc JABzAD0AJwBpAG4AdgBlAG4AdABvAHIAeQAnAA=="}
]
```

The `filter_sccm` selection matches the configuration manager by its full parent path. The attack still matches, the configuration manager event no longer does, and all three events now behave as expected.

> [!WARNING] Filter on full paths
> An exclusion that only checks the end of a path is easy to slip past. `ParentImage|endswith: '\CcmExec.exe'` also passes `C:\Users\Public\CcmExec.exe`, so any program with that name in any folder would be excluded too. Pin the full path, or add a signer field if your log has one.

## Shared exclusions

An exclusion inside the rule works well when it belongs to that rule. It works less well when the same tool trips many rules, which configuration managers always do. Every copy has to be kept in step by hand, and editing rules from a shared repository such as SigmaHQ means carrying a patch through every update.

A [Sigma filter](https://sigmahq.io/docs/meta/filters.html) moves the exclusion into its own file. The filter lists the rules it applies to by `id`, declares the [log source](/docs/sources) it covers, and holds a detection block whose condition is added to each listed rule at conversion time. The rules themselves are not changed, so you can pull a new SigmaHQ release and your exclusions still apply.

The example below is the original rule with no `filter_sccm` and an `id`, plus a filter file that excludes the configuration manager. The filter also lists a second rule, which is how one exclusion reaches every rule the tool trips. This time the test events include a second deployment tool, PDQ Deploy, which also runs encoded PowerShell and which the filter does not yet cover.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="2"
title: Encoded PowerShell
id: 9f6a1d2e-5b7c-4c1a-8e3d-2a6b4c8d0e11
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
    CommandLine|contains|windash:
      - ' -enc '
      - ' -encodedcommand '
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "attack", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
  {"_expect": false, "_note": "config manager", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Program Files\\SCCM\\CcmExec.exe", "CommandLine": "powershell -NonInteractive -enc JABzAD0AJwBpAG4AdgBlAG4AdABvAHIAeQAnAA=="},
  {"_expect": false, "_note": "PDQ Deploy", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\AdminArsenal\\PDQDeployRunner\\service-1\\PDQDeployRunner-1.exe", "CommandLine": "powershell -NoProfile -enc RwBlAHQALQBIAG8AdABGAGkAeAA="}
]
```
```yaml filter focus="6-10"
title: Software deployment tools may encode
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9f6a1d2e-5b7c-4c1a-8e3d-2a6b4c8d0e11 # Encoded PowerShell
    - 2c8e4f61-7a3b-4d9e-b1c5-6f0a8d2e4b77 # PowerShell download cradle
  selection:
    ParentImage: 'C:\Program Files\SCCM\CcmExec.exe'
  condition: not selection
```

The configuration manager is excluded and the attack still matches, but PDQ Deploy shows in red. Open the filter tab and add the PDQ runner to the `ParentImage` selection as a list. Every rule in the `rules:` list picks up the change, and none of the rule files need to be touched.

```diff [filters/deployment-tools.yml]
   selection:
-    ParentImage: 'C:\Program Files\SCCM\CcmExec.exe'
+    ParentImage:
+      - 'C:\Program Files\SCCM\CcmExec.exe'
+      - 'C:\Windows\AdminArsenal\PDQDeployRunner\service-1\PDQDeployRunner-1.exe'
```

Keep filters in their own folder next to the rules, and pass both to the converter with `sigma convert -t splunk --filter filters/ rules/`. A reviewer then sees environment-specific exclusions in one place, and a rule pulled from SigmaHQ stays byte-for-byte identical to upstream. The [filters page](/docs/pipelines/filters) covers how filters match rules and when to use one instead of a [pipeline](/docs/pipelines).

## Why rules don't fire

A rule that never fires is harder to notice than one that fires too often, because its silence looks the same as a quiet network. When a rule that matches its test events finds nothing in production, the cause is usually a mismatch between the rule and the data it runs on.

| Symptom | Usual cause |
|---|---|
| Matches in the docs, not in the SIEM | Field names differ. Your SIEM has `process.command_line`, the rule says `CommandLine`. Add a pipeline. |
| Matches some hosts only | Command-line auditing is off on the rest. 4688 without it has no `CommandLine`. |
| Fired last week, silent now | An agent update renamed a field, or events now arrive late. See [late events](/docs/splunk/late-events). |
| Matches nothing on exact values | The backend compares case-sensitively. See [SQLite](/docs/sqlite). |

> [!NOTE] Command lines in 4688 are off by default
> Windows only writes the command line into event 4688 when the [Include command line in process creation events](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) policy is enabled, and it is not enabled by default. Microsoft also warns that command lines can hold passwords, so anyone who can read the Security log can read them too.

Most of these causes show up as soon as the rule meets real data. Upload a sample of your events in the [Studio](/), and it lists the rule fields that your data does not have.

## Correlation rules

Some attacks are invisible in any single event. One failed logon is ordinary, because people mistype passwords, but ten failed logons for one account in five minutes suggests that someone is guessing.

A [correlation rule](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md) handles this by counting or ordering the matches of other rules. The base rule describes the single event and needs a `name`, and the correlation refers to it by that name. The correlation usually sits after the base rule in the same file, separated by `---`.

```yaml [brute-force.yml]
title: Failed logon
name: failed_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
---
title: Many failed logons for one account
correlation:
  type: event_count
  rules:
    - failed_logon
  group-by:
    - TargetUserName
  timespan: 5m
  condition:
    gte: 10
```

Here `failed_logon` matches event 4625, and the correlation groups those matches by `TargetUserName`. It fires when a single account reaches 10 matches within 5 minutes.

> [!FIELD] Microsoft, 2024
> Midnight Blizzard got into Microsoft's corporate email through a password spray against a legacy test tenant account with no MFA, and it [kept the number of attempts low](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) to evade detection and avoid lockouts. A fixed threshold per account is the first thing a patient attacker stays under, so pair it with a rule that counts accounts per source, as [Password spraying](/docs/deeper/spraying) shows.

> [!WARNING] Spell it group-by
> The key is `group-by`, with a hyphen. A rule that says `group_by` still loads without an error, but it counts every account together, so ten failures spread across ten different users raise the same alert as ten failures for one.

## Testing in CI

Testing by hand works for a single rule, but a rule repository changes constantly, and any change can break a rule that used to work. SigmaHQ checks every rule before it merges, and the same commands work for a private repository. The steps below start with the cheapest check.

<Steps>

### Validate syntax

```bash
sigma check --fail-on-error --fail-on-issues rules/
```

`sigma check` reads every rule in the folder and reports both syntax errors and departures from the SigmaHQ conventions. The two flags make it exit with an error in either case, so the CI job fails instead of printing a warning that nobody reads.

### Run against clean logs

A rule can be valid and still fire on ordinary activity. The [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) project publishes event logs from freshly installed Windows hosts, which contain only normal operating system behaviour. Any rule that matches them will fire on ordinary machines too, so every match is a false positive to fix before the rule ships.

### Keep test events

The events you used while writing a rule are the best evidence that it works, and they are easy to lose once the rule is merged. Save a true positive and a true negative for each rule. [Zircolite](/docs/sqlite) can check them on every commit with `--test-rules`, and it exits with an error when a rule misses, so a later edit that breaks a detection also breaks the build.

For true positives you did not capture yourself, [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) publishes small tests mapped to ATT&CK techniques that you can run in a lab and record.

> [!FIELD] SigmaHQ, 2025
> SigmaHQ now stores regression data next to its rules. A rule such as the [certutil download rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml) carries a `regression_tests_path` that points to an EVTX sample and the number of matches it must produce, and the [contributing guide](https://github.com/SigmaHQ/sigma/blob/master/CONTRIBUTING.md) runs those samples alongside the evtx-baseline false positive check.

</Steps>

## References

- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
- [Atomic Red Team tests](https://github.com/redcanaryco/atomic-red-team)
- [EVTX attack samples](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [Audit process creation (4688)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [SigmaHQ: Correlation rules](https://github.com/SigmaHQ/sigmahq.github.io/blob/main/docs/meta/correlations.md)
- [SigmaHQ: Contributing and testing](https://github.com/SigmaHQ/sigma/blob/master/CONTRIBUTING.md)
- [Nextron: evtx-baseline](https://github.com/NextronSystems/evtx-baseline)
- [Sigma specification: Correlation rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [PowerShell: about_Pwsh](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh)
- [SigmaHQ: Suspicious Execution of Powershell with Base64](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_encode.yml)
- [Microsoft: Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- [Microsoft: Volt Typhoon living-off-the-land techniques (2023)](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [Microsoft: Midnight Blizzard guidance for responders (2024)](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)
