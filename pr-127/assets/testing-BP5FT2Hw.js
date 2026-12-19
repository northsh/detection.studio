var e=`---
icon: test
title: Test and measure rules
description: Keep true and false positive events next to every rule, rerun them weekly and report the techniques you can prove.
badges: ["ATT&CK", "sigma analyze", "reporting"]
---

A technique counts as caught when a recorded attack event makes its rule fire, known noise leaves the rule quiet, and the log source the rule reads arrived this week. Check all three on every pull request and again every Monday, as a parser update can silence a rule that passed last month.

> [!TIP] Do this
> 1. Keep a true positive and a false positive next to every rule, and fail the pull request when either misbehaves.
> 2. Take the true positive from a lab recording or an incident, and the false positive from noise you closed last month.
> 3. Rerun every rule's tests weekly and send each failure to the rule's owner.
> 4. Report Proven techniques per tactic with the weekly trend, and leave the ATT&CK coverage percentage out.

## A rule tested against its guess

The first event is the one most people write, with IIS as the direct parent of \`whoami.exe\`. The second is the shape many web shells produce, passing each command to \`cmd.exe /c\`.

> [!TASK] Fix the rule
> The events bar shows one event behaving unexpectedly. Before reading on, change the rule until every event behaves as expected, without matching the ASP.NET compiler.

\`\`\`sigma live tutorial targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-11"
title: Commands started by a web server
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\\w3wp.exe'
      - '\\httpd.exe'
      - '\\tomcat9.exe'
    Image|endswith: '\\whoami.exe'
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Hand-written guess, whoami straight from IIS", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "Web shell runs the command through cmd.exe", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "Image": "C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe", "CommandLine": "csc.exe /noconfig /fullpaths @\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\Temporary ASP.NET Files\\\\root\\\\a1b2c3\\\\d4e5f6.cmdline\\""},
  {"_expect": false, "_note": "An administrator runs whoami in a console", "Computer": "WEB01.contoso.com", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /groups"}
]
\`\`\`

The second event's process is \`cmd.exe\`, and the \`whoami.exe\` it starts has \`cmd.exe\` as its parent, so nothing in that chain matches. Adding the shells fixes it, and the compiler event proves the rule didn't widen to every child of IIS.

\`\`\`diff [rules/web-server-shell.yml]
-    Image|endswith: '\\whoami.exe'
+    Image|endswith:
+      - '\\whoami.exe'
+      - '\\cmd.exe'
+      - '\\powershell.exe'
\`\`\`

An event typed from the rule's own logic only proves the rule matches itself. [Testing in CI](/docs/ci) runs this check on every pull request with \`sigma match\`.

## Test layout

Use one folder per technique, with \`tp-\` files that must match and \`fp-\` files that must not. The prefix carries the expectation, so the check needs no mapping file.

\`\`\`text
tests/
  web-shell/
    tp-cmd-whoami.json
    fp-aspnet-compile.json
  kerberoasting/
    tp-rc4-ticket.json
    fp-legacy-app.json
\`\`\`

The [CI example](/docs/ci#repository) still uses the older \`tests/attacks/\` and \`tests/benign/\` layout.

## Checking every rule has tests

Fail the build when a rule has no true positive, and list rules with no false positive weekly. On a managed platform you can't replay events through the vendor's rules, so run [scheduled atomics](#atomics-on-canary-hosts) against them instead.

## Recorded attacks

Record real attacks in a lab and keep the recordings next to the rule as true positives. [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) gives one run per technique, and [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) has about 200 Windows recordings.

\`\`\`text
tests/
  recorded/
    T1003.001/
      atomic-comsvcs-minidump.evtx    lab run, Sysmon and Security
      expected.txt                    rule ids that must fire
\`\`\`

\`sigma match\` reads EVTX and works out the log source from the channel and event ID, so a recording needs no conversion. Fail the pull request when a rule in \`expected.txt\` stops matching. [Testing in CI](/docs/ci#true-positives) has the workflow.

\`\`\`bash
sigma match -q --filter filters/ -e tests/recorded/T1003.001/atomic-comsvcs-minidump.evtx rules/
\`\`\`

### Atomics on canary hosts

A recording proves the rule matches. Scheduled atomics on canary hosts prove that today's agents, parsers and SIEM still deliver the alert. Keep the expectations in the repository, so a renamed rule breaks the loop in review.

\`\`\`yaml [tests/atomics.yml]
- technique: T1003.001
  test: 2536dee2-12fb-459a-8c37-971844fa73be   # Dump LSASS.exe Memory using comsvcs.dll
  hosts: [canary-win-01]
  expect: [a49fa4d5-11db-418c-8473-1e014a8dd462]  # Lsass Memory Dump via Comsvcs DLL
  within: 30m
\`\`\`

A nightly runner calls \`Invoke-AtomicTest T1003.001 -TestGuids <test>\` on each host, searches the SIEM for the expected rule IDs within the window, and opens a ticket for each miss. A miss is a source failure or a rule bug. Record the run into \`tests/recorded/\` so CI stops the same miss coming back.

## Rerunning every week

ATT&CK releases change which tags pass \`sigma check\` without a commit to the rules. Add a schedule so every rule's tests run each Monday.

\`\`\`diff [.github/workflows/sigma.yml]
 on:
   pull_request:
   push:
     branches: [main]
+  schedule:
+    - cron: "0 6 * * 1"
\`\`\`

That covers the converter and the test events. The SIEM side needs [atomics on canary hosts](#atomics-on-canary-hosts) and a [source health](/docs/principles/source-health) check on each source in \`sources.yml\`. Join the results on technique tag and write one row per technique per week.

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

The cron rule passes its tests and still counts as Missing, as auditd isn't shipped to the SIEM. Work down Hoped first, since each row needs only a test or a source check.

| Week | Proven | Hoped | Missing |
| --- | --- | --- | --- |
| 2026-W49 | 41 | 77 | 588 |
| 2026-W50 | 44 | 76 | 586 |
| 2026-W51 | 39 | 81 | 586 |

Five techniques moved from Proven to Hoped in week 51, which usually means a source stopped or a field was renamed.

## Counting rules with sigma analyze

\`\`\`bash
sigma analyze attack count layer.json rules/
sigma analyze attack count --min-status test --min-level high layer_high.json rules/
\`\`\`

sigma-cli 4.2.0 writes an [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) layer from the \`attack.t*\` tags. Its filters change the answer on the same 281 rules.

| Rules counted | Techniques with a rule |
| --- | --- |
| Every tagged rule | 150 |
| \`test\` status or better, \`high\` level or above | 79 |
| Rules on a log source the estate ingests ([\`reach.py\`](/docs/principles/collection)) | 118 |

The layer knows nothing about logs or tests, so every cell in it is Hoped at best. In this slice, 67 of the 118 techniques rest on a single rule. Rules tagged with a revoked technique drop out of the layer without a warning, which [\`sigma check\`](/docs/ci) catches. In a SigmaHQ clone, count \`rules/\` only, as \`rules-threat-hunting/\` and \`rules-placeholder/\` hold more than 140 tagged rules that aren't meant to alert.

## Reporting to leadership

Send the Proven count per tactic with its weekly trend, the Missing list with a named owner for each gap, and these figures. Leave out the ATT&CK coverage percentage. It counts tags, and an auditor will treat 100% as the target.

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
`;export{e as default};
//# sourceMappingURL=testing-BP5FT2Hw.js.map