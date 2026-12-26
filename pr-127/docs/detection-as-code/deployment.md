# Deployment validation

> Prove the SIEM runs what CI tested, by running converted queries in the real engine and checking that each rule is enabled, executed and raised an alert.

Source: https://detection.studio/docs/detection-as-code/deployment

[Automated testing](https://detection.studio/docs/detection-as-code/testing) proves the rule in the repository. The SIEM runs something else, a converted query on the platform's parsed fields, under a schedule, as an object anyone with console access can edit or disable. [Ship each rule](#ship-to-each-siem) in the format its platform loads, then check each link between the merged rule and an alert in the queue an analyst reads.

| Check | Fails when | Section |
| --- | --- | --- |
| Converted query in the real engine | Case rules, escaping or field types differ from Sigma's | [Run it in the SIEM](#run-it-in-the-siem) |
| Deployed rule matches `main` and is enabled | A console edit, a content pack update or an incident disabled or changed it | [Rule enabled](#rule-enabled) |
| Rule ran on schedule | A run was skipped, timed out or lost its permissions | [Rule executed](#rule-executed) |
| Alert reached a person | Routing, a notable index or a webhook dropped it | [Alert arrived](#alert-arrived) |

## Ship to each SIEM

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

Ship from the CI job that runs on merge to `main`, in the format each platform loads. Each platform guide shows the full output and the settings a backend can't write for you, such as schedules, throttling and entity mapping.

| Platform | Convert | Ship | Guide |
| --- | --- | --- | --- |
| Splunk | `sigma convert -t splunk -p splunk_windows -f savedsearches rules/` | Package `savedsearches.conf` in an app and run `splunk install app sigma_rules.tgz -update 1` | [Ship as savedsearches.conf](https://detection.studio/docs/splunk#ship-as-savedsearchesconf) |
| Elastic Security | `sigma convert -t esql -p ecs_windows -f siem_rule_ndjson rules/` | `POST /api/detection_engine/rules/_import?overwrite=true` | [Elastic](https://detection.studio/docs/elastic#converted-rule-fixes) |
| Microsoft Sentinel | `sigma convert -t kusto -p azure_monitor -p sentinel-tf.yml rules/` | `terraform apply` | [Deploy with Terraform](https://detection.studio/docs/sentinel#deploy-with-terraform) |
| Microsoft Defender | `sigma convert -t kusto -p microsoft_xdr -p defender-graph.yml <rule>` | `POST /beta/security/rules/detectionRules` on Microsoft Graph | [Promote](https://detection.studio/docs/defender#promote) |
| Cloudflare | `sigma convert -t cloudflare -f terraform rules/*.yml` | `terraform apply` | [Deploy with Terraform](https://detection.studio/docs/edge/cloudflare#deploy-with-terraform) |

Defender's custom detections have no file format to import, so a `template` postprocessing step writes the [Graph request body](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/beta/api/security-rulesroot-post-detectionrules.md) for each rule. The API takes a client-chosen `id`, so the Sigma rule ID becomes the Defender rule ID, and the next deploy updates the same rule with `PATCH /beta/security/rules/detectionRules/{id}`.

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

For the certutil rule on the [Defender](https://detection.studio/docs/defender#promote) page, pysigma-backend-kusto 1.0.1 writes this body. The `project` keeps `Timestamp`, `DeviceId` and `ReportId`, which every custom detection must return.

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

Passing `sigma match` proves the rule is right. Your SIEM runs something else. It runs the query the backend wrote, with its own case rules, escaping and field types, so the `engines` job in the [CI workflow](https://detection.studio/docs/detection-as-code/testing#workflow) loads each events file into a fresh index, stream or table and runs the converted queries there. [engine_test.py](https://github.com/northsh/detection.studio/blob/main/examples/sigma-ci/scripts/engine_test.py) only rewrites the source clause (`from *`, the Loki stream selector) to point at the loaded events, so the rest of the query is the backend's own output.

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
> Sigma matching is case-insensitive, SQLite's `LIKE` ignores ASCII case, and the Loki backend adds `(?i)` to every regular expression. ES|QL's `ends_with` and `like` compare case-sensitively, though, and 2.2.1 emitted them on the raw field. Version 2.3.0 wraps both sides in `to_lower`, and the same event passes.
>
> ```text
> 2.2.1  ends_with(Image, "\\powershell.exe")
> 2.3.0  ends_with(to_lower(`Image`), "\\powershell.exe")
> ```

Every check before this job passed, so only the real engine found the miss. That event stays in the attack file, because it pins the backend behaviour you depend on. A backend upgrade that regresses it will fail the build. The [Elastic](https://detection.studio/docs/elastic) page covers ES|QL case handling in more depth.

> [!NOTE] Splunk and KQL
> The matrix covers engines with small public images. Splunk's image runs too, but it takes minutes to start and needs a licence acceptance. Run it on a schedule rather than on every pull request. For KQL, test in a Log Analytics workspace or with the Kusto emulator on a schedule as well.

## Rule enabled

A rule merged to `main` protects nothing until the SIEM holds the same query, enabled and on schedule. A console edit during an incident, a vendor content update or a rule disabled for noise drifts away from `main` without a commit. Every night, export the deployed rules through the platform's API and compare the query text, enabled state and schedule with `build/`.

| Platform | Deployed state | Guide |
| --- | --- | --- |
| Splunk | `\| rest /servicesNS/-/-/saved/searches` returns `search`, `disabled` and `cron_schedule` for each saved search | [Splunk](https://detection.studio/docs/splunk#ship-as-savedsearchesconf) |
| Elastic Security | The detection engine's `_find` API returns each rule's `query` and `enabled` | [Elastic](https://detection.studio/docs/elastic) |
| Microsoft Sentinel | `terraform plan` lists any analytics rule changed outside Terraform | [Sentinel](https://detection.studio/docs/sentinel#deploy-with-terraform) |

Treat a difference as a failed test. Either the change goes into a pull request, or the next deploy overwrites it.

## Rule executed

An enabled rule can still fail to run. A search that hits its time limit, a run skipped on a busy search head, or a revoked permission on the rule's service identity leaves no alert and no error in the queue. Alert on any failed or skipped run of a production rule, and on any rule with no run in twice its interval.

| Platform | Run history |
| --- | --- |
| Splunk | `index=_internal sourcetype=scheduler savedsearch_name="<rule>"`, where `status=skipped` or `deferred` means a scheduled run did not happen |
| Elastic Security | Each rule's last execution status in the rules API and on the rule monitoring tab |
| Microsoft Sentinel | The `SentinelHealth` table, after health monitoring is turned on, with a `Status` for each analytics rule run |

A run that succeeds can still miss events that arrived after its look-back window closed. [Time and missing events](https://detection.studio/docs/time#lag-against-the-look-back) measures that gap per source.

## Alert arrived

A rule can run and match while the alert still fails to reach an analyst. An Enterprise Security correlation search with no notable action, a Sentinel rule that creates alerts but no incident, or an expired webhook token each drop the result after the rule has done its part. Search for the alert in the triage queue analysts read, instead of in the rule's own output. The canary loop below does this for real techniques on real hosts.

## Run one atomic by hand

Install the runner and the test definitions on a test host. The definitions contain payloads that antivirus quarantines, so exclude `C:\AtomicRedTeam` there and nowhere else.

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

<Flow title="Nightly atomic loop" :steps="[
  { label: 'Scheduler', kind: 'service', sub: '02:00 every night' },
  { label: 'Invoke-AtomicTest', kind: 'process', sub: 'canary-win-01', via: 'tests/atomics.yml' },
  { label: 'SIEM alert search', kind: 'query', sub: 'expected rule, 30 minutes', via: 'agent, parser, rule' },
  { label: 'Ticket per miss', kind: 'event', sub: 'to the rule owner', via: 'no alert', accent: true },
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

When an endpoint control blocks the atomic, the event the rule reads may not happen, so run canaries on hosts whose controls match production and read each miss with [Detection resilience](https://detection.studio/docs/resilience). [Detection health](https://detection.studio/docs/health) reruns the whole set every week, and [Measuring effectiveness](https://detection.studio/docs/coverage/effectiveness#proven-hoped-and-missing) turns the results into one row per technique.

## Shadow, release and rollback

The workflow stops at `build/`. Shipping that output is a step per platform, and the guides show it with the real converted output.

| Platform | Shipped as | Guide |
| --- | --- | --- |
| Splunk | `savedsearches.conf` in an app | [Ship as savedsearches.conf](https://detection.studio/docs/splunk#ship-as-savedsearchesconf) |
| Microsoft Sentinel | Analytics rules from Terraform | [Deploy with Terraform](https://detection.studio/docs/sentinel#deploy-with-terraform) |
| Cloudflare WAF | One `cloudflare_ruleset` from Terraform | [Deploy with Terraform](https://detection.studio/docs/edge/cloudflare#deploy-with-terraform) |

Stage new rules before they page anyone. The [status gate](https://detection.studio/docs/detection-as-code/rule-packs#build-your-own-gate) converts the same folder twice, once into a shadow set that records matches without alerting and once into the production set. A rule moves across in a one-line pull request once its shadow matches are reviewed, as [promoting by status](https://detection.studio/docs/detection-as-code/rule-packs#promoting-by-status) describes.

Deploy only from `main`, so every deployed set matches a commit you can name. A rollback is then `git revert` of the merge, which goes through the same checks. A deploy job triggered by the push to `main` ships the previous build.

CI proves the logic at merge time. A parser change can still break a rule a week later, and [Detection health](https://detection.studio/docs/health) reruns these checks on a schedule.

## References

- [Microsoft Graph: Create detectionRule](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/beta/api/security-rulesroot-post-detectionrules.md)
- [Microsoft Graph: Update detectionRule](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/beta/api/security-detectionrule-update.md)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [The example repository](https://github.com/northsh/detection.studio/tree/main/examples/sigma-ci)
- [Elastic: Rolling your own Detections as Code with Elastic Security](https://www.elastic.co/blog/detections-as-code-elastic-security)
