---
icon: test
title: Testing detections
description: Keep events that must match and events that must not next to every rule, replay recorded attacks, and run atomics on canary hosts to prove the alert arrives.
---

A rule tested only against the event its author imagined passes every time. Tests need events in the shape the log source writes them, benign events from your own estate, and a run in production that proves the alert reaches the queue. The sections below build the test events and the canaries. [Testing and deployment](/docs/detection-as-code/deployment) runs them in CI and runs the converted queries in the real engines.

| Test | Proves | Misses |
| --- | --- | --- |
| Hand-written events | The logic matches the cases you thought of | Fields the agent writes differently |
| Recorded attacks | The rule matches what the technique leaves in a real log | Your SIEM's parsing, mapping and schedule |
| Converted query in the engine | The backend's query behaves like the rule | A disabled search or a broken forwarder |
| Canary atomics | The alert reaches the SIEM from a real host | Variants of the technique you didn't run |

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

[Testing and deployment](/docs/detection-as-code/deployment) runs `sigma match` on these events for every pull request.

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

`sigma match` reads EVTX and works out the log source from the channel and event ID, so a recording needs no conversion. [Testing and deployment](/docs/detection-as-code/deployment) fails the pull request when a rule in `expected.txt` stops matching.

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

When an endpoint control blocks the atomic, the event the rule reads may not happen, so run canaries on hosts whose controls match production and read each miss with [Detection resilience](/docs/resilience). [Detection health](/docs/health) reruns the whole set every week and alerts when a source goes quiet, and [Measuring coverage](/docs/coverage#proven-hoped-and-missing) turns the results into one row per technique.

## References

- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [Microsoft: Analyzing attacks taking advantage of the Exchange Server vulnerabilities](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
