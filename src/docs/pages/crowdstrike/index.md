---
icon: crowdstrike
title: CrowdStrike Falcon
description: Convert Sigma to CrowdStrike Query Language for Falcon telemetry, and ship it as Next-Gen SIEM correlation rules with Terraform.
badges: ["windows / process_creation", "Terraform"]
---

> [!TIP] Page summary
> Convert with `crowdstrike_falcon`, rewrite path conditions on parent images into file names, and treat any converted query without `#event_simpleName` in it as broken. Deploy with the `crowdstrike_correlation_rule` Terraform resource.

Suppose your help desk is the only team allowed to run a particular administration tool. CrowdStrike ships thousands of behavioural detections, but it has no way to know who you've authorised to use that tool. You might also have a service account that shouldn't start a shell.

You can write a Sigma rule for either case or bring in a recent SigmaHQ rule for a new intrusion. Before scheduling it, check which parts of the activity Falcon records. A rule that relies on the path of a parent process is a good example of how that detail can change the detection.

Next-Gen SIEM keeps your sensors' raw telemetry in LogScale, in the `base_sensor` repository, and the [CrowdStrike backend](https://github.com/SigmaHQ/pySigma-backend-crowdstrike) turns your Sigma rule into a CrowdStrike Query Language (CQL) filter that runs over it.

The `crowdstrike_falcon` [pipeline](/docs/data-quality/field-mapping) translates Sysmon field names into Falcon's, but the events differ in what they record. Look at a process start in Falcon. The `ProcessRollup2` event gives you the path in `ImageFileName` in the form `\Device\HarddiskVolume3\...`. For the parent, you get only the file name.

## Converting with the Falcon pipeline

Look for the `#event_simpleName` tag in the first tab below, which converts SigmaHQ's [whoami /all rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml) with the Falcon pipeline. The second tab uses no pipeline at all. The command is a common first one once an intruder has a shell on a host.

```sigma live targets="log_scale@crowdstrike_falcon,log_scale" [Whoami /all]
title: Whoami /all
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|contains|windash: ' -all'
  condition: all of selection_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "An intruder enumerates its token after landing", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "The same command with a dash instead of a slash", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami.exe -all"},
  {"_expect": true, "_note": "A copy renamed to svc.exe still carries its original name", "Image": "C:\\Users\\Public\\svc.exe", "OriginalFileName": "whoami.exe", "CommandLine": "svc.exe /all"},
  {"_expect": false, "_note": "A login script that only prints the user name", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami"}
]
```

With the pipeline, your query starts with `event_platform=/^Win$/i` and a `#event_simpleName` tag filter for `ProcessRollup2` and `SyntheticProcessRollup2`, which keeps LogScale from scanning every event type in the repository. `Image` becomes `ImageFileName` and `OriginalFileName` becomes `OriginalFilename`, with a lowercase n.

Compare the fields in the second tab. Without the pipeline, the query looks for `Image` and `CommandLine`, but the image path in a Falcon process event has a different name. Even if you find the command line, the image condition can still fail. LogScale can run that search every hour without reporting a missing field or returning a match. Treat a missing `#event_simpleName` as a conversion failure.

## Reading OR before AND

CQL gives `or` a higher precedence than `and`, so `a b or c` means `a and (b or c)`. At the end of the Falcon query, the `windash` values follow the image group without brackets. In most languages you'd read that as matching any process with ` /all` in its command line.

Put brackets around anything you change by hand in the console, even where CQL doesn't need them. The query above is correct. If you append `or ParentBaseFileName=/^cmd\.exe$/i` to the end of it, you widen the last group only, which is rarely what you meant.

## Paths that Falcon does not record

A rule with a condition on a full parent path, or on a full image path outside process events, stops the conversion with "Only file name of image is available". Process events carry only the parent's file name in `ParentBaseFileName`, and network and registry events carry only `ContextBaseFileName`.

Before reading on, switch the rule below to the Falcon target and try to make it convert without losing what it detects.

```sigma live tutorial targets="log_scale@crowdstrike_falcon" fails="log_scale@crowdstrike_falcon" [Office spawning a shell, broken]
title: Office spawning a shell
logsource:
  product: windows
  category: process_creation
detection:
  parent:
    ParentImage|contains: '\Microsoft Office\'
  child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
  condition: parent and child
level: high
```

> [!SUCCESS]- Show the answer
> The rule only cares about Office as the parent, so name the Office binaries instead of their install folder. The pipeline turns your `ParentImage|endswith` into an exact match on `ParentBaseFileName`, which Falcon does record.

```sigma live targets="log_scale@crowdstrike_falcon" focus="7-9" [Office spawning a shell, fixed]
title: Office spawning a shell
logsource:
  product: windows
  category: process_creation
detection:
  parent:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
  child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
  condition: parent and child
level: high
```
```json events
[
  {"_expect": true, "_note": "A macro in a Word document starts PowerShell", "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
  {"_expect": false, "_note": "Explorer starts a shell for a user", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\cmd.exe"}
]
```

With the folder restriction gone, the rule also matches a copy of `winword.exe` in `C:\Users\Public`. That's useful here because you want to see Office starting the child wherever Office runs from.

Consider what the same change would mean for an exclusion. If the vendor's installation folder is the reason you trust a program, matching its name alone would let copies in other folders through. For the process itself, you can use a [filter file](/docs/filtering) on `ImageFileName`, which records the full device path.

Network and DNS events don't carry a command line either, but you can get one back when you triage. Each event a process causes holds that process's Falcon process ID in `ContextProcessId`, and it matches the `TargetProcessId` of the process's own `ProcessRollup2` event. A hand-written CQL `join()` on `aid` and those two fields adds `CommandLine` and `ImageFileName` to a `DnsRequest` hit, and CrowdStrike's [LogScale knowledge base](https://library.humio.com/kb/kb-do-a-join-statement.html) shows the join with `field=TargetProcessId, key=ContextProcessId`. Keep the join in hunting queries and out of scheduled rules, as it runs a second search over every process event in the window.

## Twenty SigmaHQ rules

Thirteen of twenty SigmaHQ rules produced a query that runs against Falcon telemetry, and the other seven split into two groups. The rules came from the Windows, Linux and AWS folders and were converted with backend 4.0.0 and the Falcon pipeline.

| Result | Rules | Cause |
|---|---|---|
| Conversion error | `net_connection_win_rdp_outbound_over_non_standard_tools`, `registry_set_asep_reg_keys_modification_currentversion` | `Image` path on a network or registry event |
| Conversion error | `proc_creation_win_rundll32_no_params` | `ParentImage\|contains` on a folder |
| Conversion error | `aws_iam_backdoor_users_keys` | `fieldref` with `contains`, which the backend does not support |
| Converts, matches nothing | `create_remote_thread_win_susp_relevant_source_image`, `proc_access_win_lsass_memdump`, `win_security_susp_rc4_kerberos` | The pipeline has no mapping for the category, so `SourceImage`, `TargetImage` and `EventID` pass through untouched |

The three rules that convert and match nothing are worse than the errors, because `sigma convert` in CI succeeds and the queries look plausible. You'll have to rewrite those by hand against Falcon's own event types, as there's no mapping that turns Sysmon event 10 into something Falcon records. Fail the build on any Falcon query without `#event_simpleName`. This [CI](/docs/detection-as-code/deployment) step converts the folder, prints every query that is missing the tag, and exits with an error so the merge stops before anything reaches your tenant:

```bash
sigma convert -t log_scale -p crowdstrike_falcon rules/ > falcon.txt
if grep -v '#event_simpleName' falcon.txt | grep .; then exit 1; fi
```

## Deploying as correlation rules

Next-Gen SIEM runs your scheduled queries as correlation rules, and CrowdStrike maintains a [Terraform provider](https://github.com/CrowdStrike/terraform-provider-crowdstrike) with a `crowdstrike_correlation_rule` resource. You can wrap each converted query in that resource with a `template` postprocessing step, so your folder of Sigma rules becomes a folder of `.tf` files you review with `terraform plan`.

```sigma live targets="log_scale@crowdstrike_falcon" stacked [Correlation rule]
title: Whoami all
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|contains|windash: ' -all'
  condition: all of selection_*
level: medium
```
```yaml pipeline target="log_scale" focus="5-32"
name: Falcon correlation rule
priority: 100
allowed_backends: [log_scale]
postprocessing:
  - id: correlation_rule_resource
    type: template
    template: |-
      resource "crowdstrike_correlation_rule" "{{ rule.title | lower | replace(' ', '_') }}" {
        name     = "{{ rule.title }}"
        cid      = data.crowdstrike_cid.this.cid
        severity = "{{ rule.level.name | lower if rule.level else 'medium' }}"
        status   = "active"

        search = {
          filter       = <<-EOT
            #repo="base_sensor" {{ query }}
          EOT
          lookback     = "1h15m"
          trigger_mode = "summary"
        }

        schedule = {
          interval = "1h0m"
          start_on = var.rules_start_on
        }

        notifications = [{
          type         = "email"
          is_guardrail = true
          recipients   = ["soc@example.com"]
        }]
      }
```

The heredoc in that resource passes the backslashes in CQL regexes through without the double escaping a quoted HCL string would need. The provider's [resource documentation](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/docs/resources/correlation_rule.md) sets the other constraints. Your `start_on` must be at least 15 minutes in the future when you create the rule, and the interval can't be shorter than five minutes. The lookback can reach 168 hours, and every rule needs at least one notification marked `is_guardrail`.

CrowdStrike deactivates a rule at 50 outcomes if it runs more than once a day and at 100 otherwise, and the guardrail notification tells you. The `summary` trigger mode above writes one outcome per run, while `verbose` writes one per matching result, so a noisy rule in `verbose` mode can be off after its first run. Send guardrail notifications to the detection engineering channel rather than to the security operations centre (SOC).

Set the lookback 15 minutes longer than the interval, so an event that reaches the cloud late still falls inside the next window. The provider's `use_ingest_time` flag searches by arrival instead, at the cost of alert timestamps that differ from the host's.

<Cards>
<Card href="/docs/time#late-events" title="Late events">Why the windows overlap.</Card>
</Cards>

## Falcon Data Replicator exports

Use the backend's `crowdstrike_fdr` pipeline when LogScale reads a Falcon Data Replicator (FDR) export, which copies Falcon telemetry to S3 for your own lake. It differs from the Falcon one mainly in writing `event_simpleName` as a plain field instead of a `#` tag. For SQL over the same files, the [data lake guide](/docs/datalake) maps the fields in a page pipeline.

## References

- [pySigma CrowdStrike backend](https://github.com/SigmaHQ/pySigma-backend-crowdstrike)
- [Terraform: crowdstrike_correlation_rule](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/docs/resources/correlation_rule.md)
- [CrowdStrike Terraform provider](https://github.com/CrowdStrike/terraform-provider-crowdstrike)
- [SigmaHQ: whoami /all execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml)
- [CQL operator precedence](https://library.humio.com/crowdstrike-query-language/syntax-operators.html)
- [CrowdStrike LogScale: FAQ on join() statements](https://library.humio.com/kb/kb-do-a-join-statement.html)
- [Splunk Security Content: CrowdStrike ProcessRollup2 data source](https://research.splunk.com/sources/cbb06880-9dd9-4542-ac60-bd6e5d3c3e4e/)
