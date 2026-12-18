---
icon: test
title: Test before you ship
description: A rule is ready when it matches the attack and stays quiet during normal activity.
---

Test every rule with two kinds of event: events it must match, and events it must ignore.

## True and false positives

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
  {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
  {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Program Files\\SCCM\\CcmExec.exe", "CommandLine": "powershell -NonInteractive -enc JABzAD0AJwBpAG4AdgBlAG4AdABvAHIAeQAnAA=="},
  {"Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "ParentImage": "C:\\Windows\\explorer.exe", "CommandLine": "pwsh -File build.ps1"}
]
```

The second event comes from a configuration manager, which runs encoded commands every hour. Without a filter, the rule would alert on every one of them.

## Tune with filters

Name exclusions `filter_*` and keep them next to the selection they tune.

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
  {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
  {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Program Files\\SCCM\\CcmExec.exe", "CommandLine": "powershell -NonInteractive -enc JABzAD0AJwBpAG4AdgBlAG4AdABvAHIAeQAnAA=="}
]
```

> [!WARNING] Filter on full paths
> `ParentImage|endswith: '\CcmExec.exe'` also passes `C:\Users\Public\CcmExec.exe`. Pin the full path, or add a signer field if your log has one.

## Shared exclusions: Sigma filters

When the same exclusion applies to many rules, put it in a [Sigma filter](https://sigmahq.io/docs/meta/filters.html) instead of copying it. The filter names the rules it applies to, by `id` or `name`. The rules themselves are not changed.

```yaml [exclusions.yml]
title: Config manager is allowed to encode
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - encoded-powershell
  selection:
    ParentImage: 'C:\Program Files\SCCM\CcmExec.exe'
  condition: not selection
```

## Why rules never fire

| Symptom | Usual cause |
|---|---|
| Matches in the docs, not in the SIEM | Field names differ. Your SIEM has `process.command_line`, the rule says `CommandLine`. Add a pipeline. |
| Matches some hosts only | Command-line auditing is off on the rest. 4688 without it has no `CommandLine`. |
| Fired last week, silent now | An agent update renamed a field, or events now arrive late. See [late events](/docs/splunk/late-events). |
| Matches nothing on exact values | The backend compares case-sensitively. See [SQLite](/docs/sqlite). |

> [!TIP]
> In the [Studio](/), upload a sample of real events. It lists rule fields your data doesn't have.

## Correlate when one event is not enough

A correlation rule counts or orders the matches of other rules. Ten failed logons for one account in five minutes is a typical example. The base rule needs a `name`, and the correlation usually sits after it in the same file.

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

> [!WARNING] Spell it group-by
> The key is `group-by`, with a hyphen. A rule that says `group_by` still loads, but it counts every account together.

## Test in CI

SigmaHQ checks every rule before it merges, and the same commands work for a private rule repository.

<Steps>

### Validate the syntax and conventions

```bash
sigma check --fail-on-error --fail-on-issues rules/
```

### Run the rules against clean logs

The [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) project publishes event logs from freshly installed Windows hosts. Any rule that matches them will fire on ordinary machines too.

### Keep the events that prove each rule

Save a true positive and a true negative for each rule. [Zircolite](/docs/sqlite) can check them on every commit with `--test-rules`, and it exits with an error when a rule misses.

</Steps>

## References

- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
- [Atomic Red Team tests](https://github.com/redcanaryco/atomic-red-team)
- [EVTX attack samples](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [Audit process creation (4688)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [SigmaHQ: Correlation rules](https://github.com/SigmaHQ/sigmahq.github.io/blob/main/docs/meta/correlations.md)
- [SigmaHQ: Contributing and testing](https://github.com/SigmaHQ/sigma/blob/master/CONTRIBUTING.md)
- [Nextron: evtx-baseline](https://github.com/NextronSystems/evtx-baseline)
