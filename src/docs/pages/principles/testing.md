---
icon: test
title: Test with real data
description: Give every rule a true-positive event that must fire and known noise that must not, and keep both next to the rule.
---

Every rule needs at least one event that must make it fire and at least one piece of known noise that must not. If you can't produce an event that fires the rule, the rule isn't coverage, however good the logic looks. Events copied from a lab run or a real incident beat events you type, because they carry the parent process, quoting and field nesting your SIEM stores.

> [!TIP] Do this
> 1. Keep a true positive and a false positive with every rule, and make the pull request fail when either one misbehaves.
> 2. Take the true positive from a recording or a report, as an event written from the rule's own logic only proves the rule matches itself.
> 3. Take the false positive from the noise you closed last month, so the test proves the fix stays in place.

## A rule tested against its guess

The rule below catches `whoami.exe` started by a web server, the same rule the [introduction](/docs/introduction) converts. The first event is the one most people write first, with the web server as the direct parent. The second is the shape many web shells produce, as they pass each command to `cmd.exe /c`.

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

The bar reads 3/4 as expected, because the second event's process is `cmd.exe`. The `whoami.exe` it starts has `cmd.exe` as its parent, so neither event in that chain matches the rule. Adding the shells to the image list fixes it, and the compiler event proves the change didn't widen the rule to every child of IIS.

```diff [rules/web-server-shell.yml]
-    Image|endswith: '\whoami.exe'
+    Image|endswith:
+      - '\whoami.exe'
+      - '\cmd.exe'
+      - '\powershell.exe'
```

[Getting started](/docs/first-rule#prove-it-with-events) walks through the same loop on AWS events, and [Testing in CI](/docs/ci) runs it on every pull request with `sigma match`.

## Test layout

Today the [CI example](/docs/ci#repository) keeps one attack file per rule in `tests/attacks/` and one benign file per log source in `tests/benign/`. These docs are moving to one folder per technique, with true positives that must match and false positives that must not.

```text
tests/
  web-shell/
    tp-cmd-whoami.json
    fp-aspnet-compile.json
  kerberoasting/
    tp-rc4-ticket.json
    fp-legacy-app.json
```

The `tp-` and `fp-` prefixes carry the expectation in the file name, so the check needs no mapping file and a reviewer sees both halves in the diff.

## Checking every rule has tests

Fail the build when a rule has no true positive, and report the rules with no false positive each week. A rule with no true positive goes back to its owner, as the rule has not yet been shown to fire. [Recorded attacks](/docs/operating-model#testing-on-recorded-attacks) covers where real true positives come from, from Atomic Red Team runs to scheduled atomics on canary hosts.

A managed platform team can't run the vendor's rules against its own events, so it tests its custom rules this way and tests the vendor's content with scheduled atomics. A team with a self-built pipeline can run both halves in CI against every rule it deploys.

## References

- [Sigma CLI: sigma match](https://github.com/SigmaHQ/sigma-cli)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [Microsoft: Analyzing attacks taking advantage of the Exchange Server vulnerabilities](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
