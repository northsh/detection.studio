---
icon: target
title: Deployment validation
description: Prove the SIEM runs what CI tested, by running converted queries in the real engine and checking that each rule is enabled, executed and raised an alert.
---

A rule can pass [automated testing](/docs/detection-as-code/testing) and still leave the analyst's queue empty. Suppose you replay a recorded PowerShell command and the rule picks it up. In production the same command might appear with different capitalisation, and your SIEM may compare the two strings differently from the tool that ran your tests.

Even if the converted query finds the event, someone with the right access can still change the search in the console or disable it during an incident. [Ship each rule](#ship-to-each-siem) in the format your platform loads and keep a record of what you intended to deploy. You can then work through the checks below to find out how far an event got on its way to the analyst's queue.

| Check | Fails when | Section |
| --- | --- | --- |
| Converted query in the real engine | Case rules, escaping or field types differ from Sigma's | [Run it in the SIEM](#run-it-in-the-siem) |
| Deployed rule matches `main` and is enabled | A console edit, a content pack update or an incident disabled or changed it | [Rule enabled](#rule-enabled) |
| Rule ran on schedule | A run was skipped, timed out or lost its permissions | [Rule executed](#rule-executed) |
| Alert reached a person | Routing, a notable index or a webhook dropped it | [Alert arrived](#alert-arrived) |

## Ship to each SIEM

You can keep one folder of Sigma rules even if your team runs several SIEMs. Follow the branches in the diagram to see where the deployment job needs a different output for each platform.

<Flow title="One rules folder to five platforms" mode="push" :steps="[
  { label: 'rules/', kind: 'file', sub: 'merged to main', icon: 'rule' },
  { label: 'sigma convert', kind: 'process', sub: 'one format per platform', via: 'CI on merge', icon: 'rule' },
  { label: 'Deploy', kind: 'service', via: 'files in build/', branches: [
    { label: 'Splunk app', kind: 'file', sub: 'savedsearches.conf', icon: 'splunk' },
    { label: 'Kibana rules API', kind: 'service', sub: 'rules.ndjson', icon: 'elastic' },
    { label: 'Sentinel', kind: 'service', sub: 'Terraform', icon: 'microsoft' },
    { label: 'Defender', kind: 'service', sub: 'Graph API', icon: 'defender' },
    { label: 'Cloudflare', kind: 'service', sub: 'Terraform', icon: 'cloudflare' },
  ] },
]" />

Have the CI job that runs on merge to `main` produce the format your platform loads. Before you deploy it, check the corresponding guide for settings you'll need to supply yourself. Depending on the backend, those can include schedules, throttling and entity mapping.

| Platform | Convert | Ship | Guide |
| --- | --- | --- | --- |
| Splunk | `sigma convert -t splunk -p splunk_windows -f savedsearches rules/` | Package `savedsearches.conf` in an app and run `splunk install app sigma_rules.tgz -update 1` | [Ship as savedsearches.conf](/docs/splunk#ship-as-savedsearchesconf) |
| Elastic Security | `sigma convert -t esql -p ecs_windows -f siem_rule_ndjson rules/` | `POST /api/detection_engine/rules/_import?overwrite=true` | [Elastic](/docs/elastic#converted-rule-fixes) |
| Microsoft Sentinel | `sigma convert -t kusto -p azure_monitor -p sentinel-tf.yml rules/` | `terraform apply` | [Deploy with Terraform](/docs/sentinel#deploy-with-terraform) |
| Microsoft Defender | `sigma convert -t kusto -p microsoft_xdr -p defender-graph.yml <rule>` | `POST /beta/security/rules/detectionRules` on Microsoft Graph | [Promote](/docs/defender#promote) |
| Cloudflare | `sigma convert -t cloudflare -f terraform rules/*.yml` | `terraform apply` | [Deploy with Terraform](/docs/edge/cloudflare#deploy-with-terraform) |

Defender's custom detections have no file format to import. A `template` postprocessing step writes the [Graph request body](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/beta/api/security-rulesroot-post-detectionrules.md) for each rule. The API takes a client-chosen `id`, so the Sigma rule ID becomes the Defender rule ID. The next deploy updates the same rule with `PATCH /beta/security/rules/detectionRules/{id}`.

```yaml [defender-graph.yml]
name: Defender custom detection
priority: 100
postprocessing:
  - id: defender_graph_rule
    type: template
    template: |-
      {{ {
        "id": rule.id | string,
        "displayName": rule.title,
        "status": "enabled",
        "queryCondition": {"queryText": query ~ "\n| project Timestamp, DeviceId, ReportId, DeviceName, AccountName, FolderPath, ProcessCommandLine"},
        "schedule": {"frequency": "PT1H"},
        "detectionAction": {"alertTemplate": {
          "title": rule.title,
          "description": rule.description,
          "severity": rule.level.name | lower,
          "entityMappings": {"hosts": [{"deviceIdColumn": "DeviceId", "fullNameColumn": "DeviceName"}]}
        }}
      } | tojson(indent=2) }}
```

Every custom detection must return `Timestamp`, `DeviceId` and `ReportId`, so the template's `project` keeps them. For the certutil rule on the [Defender](/docs/defender#promote) page, pysigma-backend-kusto 1.0.1 writes this body.

```json [sigma-cli output]
{
  "detectionAction": {
    "alertTemplate": {
      "description": "Certutil fetching a file from a URL.",
      "entityMappings": {
        "hosts": [
          {
            "deviceIdColumn": "DeviceId",
            "fullNameColumn": "DeviceName"
          }
        ]
      },
      "severity": "medium",
      "title": "Certutil download"
    }
  },
  "displayName": "Certutil download",
  "id": "0b7c9d4e-2f1a-4c3b-8e5d-6a7f8b9c0d1e",
  "queryCondition": {
    "queryText": "DeviceProcessEvents\n| where (FolderPath endswith \"\\\\certutil.exe\" or ProcessVersionInfoOriginalFileName =~ \"CertUtil.exe\") and (ProcessCommandLine contains \"-urlcache\" or ProcessCommandLine contains \"/urlcache\" or ProcessCommandLine contains \"\u2013urlcache\" or ProcessCommandLine contains \"\u2014urlcache\" or ProcessCommandLine contains \"\u2015urlcache\")\n| project Timestamp, DeviceId, ReportId, DeviceName, AccountName, FolderPath, ProcessCommandLine"
  },
  "schedule": {
    "frequency": "PT1H"
  },
  "status": "enabled"
}
```

The CI step converts one rule at a time, so each body is a separate request. `id` isn't one of the properties an [update](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/beta/api/security-detectionrule-update.md) accepts, so the `PATCH` sends the body without it. The token needs the `CustomDetection.ReadWrite.All` permission.

```bash [deploy-defender.sh]
for rule in rules/windows/*.yml; do
  id=$(yq '.id' "$rule")
  sigma convert -t kusto -p microsoft_xdr -p defender-graph.yml "$rule" > body.json
  url="https://graph.microsoft.com/beta/security/rules/detectionRules"
  if curl -sf -H "Authorization: Bearer $GRAPH_TOKEN" "$url/$id" > /dev/null; then
    jq 'del(.id)' body.json | curl -sf -X PATCH -H "Authorization: Bearer $GRAPH_TOKEN" -H "Content-Type: application/json" -d @- "$url/$id"
  else
    curl -sf -X POST -H "Authorization: Bearer $GRAPH_TOKEN" -H "Content-Type: application/json" -d @body.json "$url"
  fi
done
```

## Run it in the SIEM

To find out whether the converted query behaves like your rule, give both the same events. A match in `sigma match` can disappear in your SIEM if the engine handles case, escaping or field types differently.

The `engines` job in the [CI workflow](/docs/detection-as-code/testing#workflow) loads each events file into a fresh index, stream or table. To direct the query to those events, [engine_test.py](https://github.com/northsh/detection.studio/blob/main/examples/sigma-ci/scripts/engine_test.py) changes only the source clause (`from *` or the Loki stream selector). That leaves the rest of the backend's output intact for the test.

Before reading on, try to predict which engines catch this event. Windows records the image path as `C:\WINDOWS\...` on many hosts, and attackers type switches in any case.

```json [tests/attacks/encoded-powershell.jsonl, third line]
{"Image": "C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\PowerShell.exe", "ParentImage": "C:\\WINDOWS\\system32\\cmd.exe", "CommandLine": "PowerShell.exe -NoP -W Hidden -ENC SQBFAFgA"}
```

> [!SUCCESS]- Show the answer
> With pysigma-backend-elasticsearch 2.2.1 the result was a miss in one engine.
>
> ```text
> ok   rules/encoded-powershell.yml matched 3 of 3                  # sigma match
> ok   sqlite encoded-powershell.yml: 3/3 attacks, 0 benign
> ok   loki encoded-powershell.yml: 3/3 attacks, 0 benign
> FAIL elasticsearch encoded-powershell.yml: 2/3 attacks, 0 benign
> ```
>
> Sigma matching is case-insensitive, SQLite's `LIKE` ignores ASCII case, and the Loki backend adds `(?i)` to every regular expression. ES|QL's `ends_with` and `like` compare case-sensitively, though. Version 2.2.1 emitted them on the raw field. Version 2.3.0 wraps both sides in `to_lower`, and the same event passes.
>
> ```text
> 2.2.1  ends_with(Image, "\\powershell.exe")
> 2.3.0  ends_with(to_lower(`Image`), "\\powershell.exe")
> ```

The earlier checks all passed. It took a run against the real engine to show that the query missed an event. Keep that event in the attack file and the build will fail if a future backend release introduces the same problem.

<Cards>
<Card href="/docs/elastic">ES|QL case handling in more depth.</Card>
</Cards>

> [!NOTE] Splunk and KQL
> The matrix covers engines with small public images. Splunk's image runs too, but it takes minutes to start and needs a licence acceptance, so run it on a schedule rather than on every pull request. For KQL, test in a Log Analytics workspace or with the Kusto emulator on a schedule as well.

## Rule enabled

Once you've merged a rule into `main`, you have a record of which query should be running and when. The SIEM can tell a different story. Someone might have edited a search in the console during an incident or disabled a noisy rule, and a vendor content update can also change the live search without a commit to `main`.

To catch those changes, export the deployed rules each night through the platform's API. Compare the query text, enabled state and schedule with `build/` using the checks below.

| Platform | Deployed state | Guide |
| --- | --- | --- |
| Splunk | `\| rest /servicesNS/-/-/saved/searches` returns `search`, `disabled` and `cron_schedule` for each saved search | [Splunk](/docs/splunk#ship-as-savedsearchesconf) |
| Elastic Security | The detection engine's `_find` API returns each rule's `query` and `enabled` | [Elastic](/docs/elastic) |
| Microsoft Sentinel | `terraform plan` lists any analytics rule changed outside Terraform | [Sentinel](/docs/sentinel#deploy-with-terraform) |

Treat any difference as a failed test and find out why the live rule changed. If the team wants to keep an adjustment made during an incident, put it in a pull request before the next deployment overwrites it.

## Rule executed

Even when the settings agree, you'll still need the run history to tell whether the search finished. A busy search head may have skipped a run, or the search may have timed out or lost a permission it needed. You might see none of those errors in the analyst's queue.

Alert on failed or skipped production runs. To catch a rule that stops running altogether, also alert when twice its scheduled interval has passed since the last run.

| Platform | Run history |
| --- | --- |
| Splunk | `index=_internal sourcetype=scheduler savedsearch_name="<rule>"`, where `status=skipped` or `deferred` means a scheduled run did not happen |
| Elastic Security | Each rule's last execution status in the rules API and on the rule monitoring tab |
| Microsoft Sentinel | The `SentinelHealth` table, after health monitoring is turned on, with a `Status` for each analytics rule run |

A run that succeeds can still miss events that arrived after its look-back window closed. [Time and missing events](/docs/time#lag-against-the-look-back) measures that gap per source.

## Alert arrived

Look for the alert in the triage queue your analysts read. If the rule matched but the queue is empty, check what should have happened after the match.

In Enterprise Security, a correlation search may be missing its notable action. In Sentinel, a rule can create an alert without opening an incident. If you rely on a webhook, its token may have expired. The canary loop below checks delivery using real techniques on real hosts.

## Run one atomic by hand

Install the runner on a test host and exclude `C:\AtomicRedTeam` from antivirus there and nowhere else, because the test definitions contain payloads that antivirus quarantines.

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

The technique pages name each test by GUID, which stays the same when the project renumbers its tests. Read what one does with `-ShowDetails`, fetch what it needs with `-GetPrereqs`, run it, then undo it with `-Cleanup`. On Linux and macOS, install PowerShell first.

```powershell
$guid = '5c2571d0-1572-416d-9676-812e64ca9f44'
Invoke-AtomicTest T1003.002 -TestGuids $guid -ShowDetails
Invoke-AtomicTest T1003.002 -TestGuids $guid
Invoke-AtomicTest T1003.002 -TestGuids $guid -Cleanup
```

## Atomics on canary hosts

A recording can keep passing in CI long after an agent update or parser change has altered the events reaching your SIEM. On a canary host you can repeat a known test each night and follow the fresh events through the same controls as the rest of your fleet.

<Flow title="Nightly atomic loop" :steps="[
  { label: 'Scheduler', kind: 'service', sub: '02:00 every night' },
  { label: 'Invoke-AtomicTest', kind: 'process', sub: 'canary-win-01', via: 'tests/atomics.yml' },
  { label: 'SIEM alert search', kind: 'query', sub: 'expected rule, 30 minutes', via: 'agent, parser, rule' },
  { label: 'Ticket per miss', kind: 'event', sub: 'to the rule owner', via: 'no alert', accent: true },
]" />

Notice where the nightly check ends. A disabled search would leave the recorded test unaffected, but the missing alert should open a ticket for the owner. The file below tells the runner which alert to expect, on which host and how long to wait.

```yaml [tests/atomics.yml]
- technique: T1003.001
  test: 2536dee2-12fb-459a-8c37-971844fa73be   # Dump LSASS.exe Memory using comsvcs.dll
  hosts: [canary-win-01]
  expect: Lsass Memory Dump via Comsvcs DLL      # rule a49fa4d5-11db-418c-8473-1e014a8dd462
  within: 30m
```

Run `run-atomics.ps1` from a Windows runner with the `Invoke-AtomicRedTeam` and `powershell-yaml` modules installed.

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

Once the `within` window closes, the runner checks Splunk Enterprise Security for each expected combination of rule and host. A count of 0 opens a ticket. Saving the events in `tests/recorded/` also gives you a way to reproduce the miss in CI if the problem lies in the rule's logic.

```spl
index=notable earliest=-30m search_name="*Lsass Memory Dump via Comsvcs DLL*" dest="canary-win-01"
| stats count
```

When you investigate a missing alert, check what happened on the canary host first. Its controls should match production, and one of them may have stopped the test before it generated the event your rule needs. [Detection resilience](/docs/resilience) explains how to interpret that result.

<Cards>
<Card href="/docs/health">Rerun the whole set every week.</Card>
<Card href="/docs/coverage/effectiveness#proven-hoped-and-missing" title="Proven, hoped and missing">Turn the results into one row per technique.</Card>
</Cards>

## Shadow, release and rollback

The CI workflow stops at `build/`, and shipping that output takes a step per platform. The guides show each with the real converted output.

| Platform | Shipped as | Guide |
| --- | --- | --- |
| Splunk | `savedsearches.conf` in an app | [Ship as savedsearches.conf](/docs/splunk#ship-as-savedsearchesconf) |
| Microsoft Sentinel | Analytics rules from Terraform | [Deploy with Terraform](/docs/sentinel#deploy-with-terraform) |
| Cloudflare WAF | One `cloudflare_ruleset` from Terraform | [Deploy with Terraform](/docs/edge/cloudflare#deploy-with-terraform) |

Stage new rules before they page anyone. The [status gate](/docs/detection-as-code/rule-packs#build-your-own-gate) converts the same folder twice, once into a shadow set that records matches without alerting and once into the production set. A rule moves across in a one-line pull request once its shadow matches are reviewed, as [promoting by status](/docs/detection-as-code/rule-packs#promoting-by-status) describes.

Deploying only from `main` lets you trace the live set of rules to a specific commit. If you need to roll back, use `git revert` on the merge and put the change through the same checks. The push to `main` then triggers the deployment job that ships the previous build.

A parser change can break a rule a week after CI proved its logic. [Detection health](/docs/health) reruns these checks on a schedule.

## References

- [Microsoft Graph: Create detectionRule](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/beta/api/security-rulesroot-post-detectionrules.md)
- [Microsoft Graph: Update detectionRule](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/beta/api/security-detectionrule-update.md)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [The example repository](https://github.com/northsh/detection.studio/tree/main/examples/sigma-ci)
- [Elastic: Rolling your own Detections as Code with Elastic Security](https://www.elastic.co/blog/detections-as-code-elastic-security)
