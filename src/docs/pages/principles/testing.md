---
icon: test
title: Test and measure rules
description: Keep true and false positive events next to every rule, rerun them weekly and report the techniques you can prove.
badges: ["ATT&CK", "sigma analyze", "reporting"]
---

A technique counts as Proven when three checks pass in the same week, and a parser update can fail the third after the first two passed in CI.

<Flow title="Checks behind one Proven technique" :steps="[
  { label: 'Recorded attack', sub: 'tp- events or EVTX', icon: 'test' },
  { label: 'sigma match', sub: 'rule fires, noise quiet', icon: 'ci', via: 'pull request' },
  { label: 'Canary atomic', sub: 'alert reaches the SIEM', icon: 'target', via: 'nightly' },
  { label: 'Source health', sub: 'log arrived this week', icon: 'clock', via: 'weekly' },
  { label: 'Proven', sub: 'one row per technique', icon: 'shield', via: 'join on tag', accent: true },
]" />

## A rule tested against its guess

The first event is the one most people write, with IIS as the direct parent of `whoami.exe`. The second is the shape many web shells produce, passing each command to `cmd.exe /c`.

> [!TASK] Fix the rule
> The events bar shows one event behaving unexpectedly. Before reading on, change the rule until every event behaves as expected, without matching the ASP.NET compiler.

```sigma live tutorial targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-11"
title: Commands started by a web server
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\httpd.exe'
      - '\tomcat9.exe'
    Image|endswith: '\whoami.exe'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Hand-written guess, whoami straight from IIS", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "Web shell runs the command through cmd.exe", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe", "CommandLine": "csc.exe /noconfig /fullpaths @\"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\root\\a1b2c3\\d4e5f6.cmdline\""},
  {"_expect": false, "_note": "An administrator runs whoami in a console", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /groups"}
]
```

The second event's process is `cmd.exe`, so the `Image` list misses it. Adding the shells fixes it, and the compiler event shows the rule didn't widen to every child of IIS.

```diff [rules/web-server-shell.yml]
-    Image|endswith: '\whoami.exe'
+    Image|endswith:
+      - '\whoami.exe'
+      - '\cmd.exe'
+      - '\powershell.exe'
```

[Testing in CI](/docs/ci) runs `sigma match` on these events for every pull request.

## Test folder per rule

Each rule file gets a folder of `tp-` events that must match and `fp-` events that must not, so the check needs no mapping file.

```text
rules/
  web-server-shell.yml
  kerberoasting.yml
tests/
  web-server-shell/
    tp-cmd-whoami.json
    fp-aspnet-compile.json
  kerberoasting/
    tp-rc4-ticket.json        no fp- file yet, reported as a warning
```

This script fails the build for a rule with no true positive. It also prints the rules with no false positive. Run it as a CI step before `sigma match`.

```bash [scripts/check-tests.sh]
status=0
for rule in rules/*.yml; do
  name=$(basename "$rule" .yml)
  compgen -G "tests/$name/tp-*.json" > /dev/null || { echo "no true positive: $rule"; status=1; }
  compgen -G "tests/$name/fp-*.json" > /dev/null || echo "no false positive: $rule"
done
exit $status
```

Vendor-managed rules can't be replayed this way. They get [canary atomics](#atomics-on-canary-hosts) only.

## Recorded attacks

```text
tests/
  recorded/
    T1003.001/
      atomic-comsvcs-minidump.evtx    lab run, Sysmon and Security
      expected.txt                    rule ids that must fire
```

A lab recording has the fields the agent wrote, where a hand-typed event has the fields the rule's author expected. [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) gives one run per technique, and [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) has about 200 Windows recordings.

`sigma match` reads EVTX and works out the log source from the channel and event ID, so a recording needs no conversion. [Testing in CI](/docs/ci#true-positives) fails the pull request when a rule in `expected.txt` stops matching.

```bash
sigma match -q --filter filters/ -e tests/recorded/T1003.001/atomic-comsvcs-minidump.evtx rules/
```

### Atomics on canary hosts

<Flow title="Nightly atomic loop" :steps="[
  { label: 'Scheduler', sub: '02:00 every night', icon: 'clock' },
  { label: 'Invoke-AtomicTest', sub: 'canary-win-01', icon: 'windows', via: 'tests/atomics.yml' },
  { label: 'SIEM alert search', sub: 'expected rule, 30 minutes', icon: 'target', via: 'agent, parser, rule' },
  { label: 'Ticket per miss', sub: 'to the rule owner', icon: 'rule', via: 'no alert', accent: true },
]" />

A recording keeps passing in CI after an agent update, a parser change or a disabled saved search has stopped the alert in production.

```yaml [tests/atomics.yml]
- technique: T1003.001
  test: 2536dee2-12fb-459a-8c37-971844fa73be   # Dump LSASS.exe Memory using comsvcs.dll
  hosts: [canary-win-01]
  expect: Lsass Memory Dump via Comsvcs DLL      # rule a49fa4d5-11db-418c-8473-1e014a8dd462
  within: 30m
```

Run this from a Windows runner with the `Invoke-AtomicRedTeam` and `powershell-yaml` modules installed.

```powershell [scripts/run-atomics.ps1]
Import-Module invoke-atomicredteam, powershell-yaml
$tests = Get-Content tests/atomics.yml -Raw | ConvertFrom-Yaml
foreach ($t in $tests) {
  foreach ($h in $t.hosts) {
    $s = New-PSSession -ComputerName $h
    Invoke-AtomicTest $t.technique -TestGuids $t.test -Session $s
    Invoke-AtomicTest $t.technique -TestGuids $t.test -Session $s -Cleanup
    Remove-PSSession $s
  }
}
```

After the `within` window, the runner runs this Splunk Enterprise Security search for each expected rule and host. A count of 0 opens a ticket, and the run's events go into `tests/recorded/` so CI catches the same miss next time.

```spl
index=notable earliest=-30m search_name="*Lsass Memory Dump via Comsvcs DLL*" dest="canary-win-01"
| stats count
```

## Rerunning every week

An ATT&CK release can revoke a technique a rule is tagged with, and `sigma check` starts failing with no commit to `rules/`, so this schedule runs the same workflow every Monday at 06:00 UTC.

```diff [.github/workflows/sigma.yml]
 on:
   pull_request:
   push:
     branches: [main]
+  schedule:
+    - cron: "0 6 * * 1"
```

The SIEM side comes from the [canary atomics](#atomics-on-canary-hosts) and [source health](/docs/principles/source-health), joined on technique tag into one row per technique per week.

## Proven, hoped and missing

| State | Meaning |
| --- | --- |
| Proven | The rule's true positive fires, its false positive stays quiet, and the source arrived this week |
| Hoped | A rule exists, but it has no test or its source isn't confirmed |
| Missing | No rule, or no source for the rule to read |

| Technique | Tests | Source | State |
| --- | --- | --- | --- |
| T1098 Account Manipulation | Pass | Backstage audit arriving | Proven |
| T1003.001 LSASS Memory | None yet | Sysmon arriving | Hoped |
| T1053.003 Cron | Pass | auditd not shipped | Missing |

The cron rule passes its tests and still counts as Missing. The auditd log isn't shipped to the SIEM.

| Week | Proven | Hoped | Missing |
| --- | --- | --- | --- |
| 2026-W49 | 41 | 77 | 588 |
| 2026-W50 | 44 | 76 | 586 |
| 2026-W51 | 39 | 81 | 586 |

In week 51 five techniques moved from Proven to Hoped, the pattern a stopped source or a renamed field leaves.

## Counting rules with sigma analyze

```bash
sigma analyze attack count layer.json rules/
sigma analyze attack count --min-status test --min-level high layer_high.json rules/
```

sigma-cli 4.2.0 writes an [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) layer from the `attack.t*` tags. Its filters change the answer on the same 281 rules.

| Rules counted | Techniques with a rule |
| --- | --- |
| Every tagged rule | 150 |
| `test` status or better, `high` level or above | 79 |
| Rules on a log source the estate ingests ([`reach.py`](/docs/principles/collection)) | 118 |

The layer knows nothing about logs or tests. Every cell in it is Hoped at best. Rules tagged with a revoked technique drop out of the layer without a warning, which [`sigma check`](/docs/ci) catches. In a SigmaHQ clone, `rules-threat-hunting/` and `rules-placeholder/` add more than 140 tagged rules that don't alert, so count `rules/` only.

## Reporting to leadership

The weekly report carries the Proven count per tactic with its trend, the Missing list with an owner per gap, and these figures. An ATT&CK coverage percentage counts tags, so it stays out.

| Figure | Source |
| --- | --- |
| Log coverage | Expected hosts and sources reporting, from [source health](/docs/principles/source-health) |
| Efficacy | Scheduled atomics whose expected rule fired |
| False positive rate | Alerts closed as false positive, per rule over 90 days |
| Mean time to respond | Alert created to first analyst action |
| Mean time to resolve | Alert created to alert closed |

## References

- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)
- [Sigma tags appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [GitHub Docs: Events that trigger workflows (schedule)](https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md)
- [Microsoft: Analyzing attacks taking advantage of the Exchange Server vulnerabilities](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
