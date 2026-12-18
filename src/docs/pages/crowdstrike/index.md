---
icon: crowdstrike
title: CrowdStrike Falcon LogScale
description: Convert Sigma to CrowdStrike Query Language for Falcon telemetry, and ship it as Next-Gen SIEM correlation rules with Terraform.
badges: ["windows / process_creation", "Terraform"]
---

> [!TIP] Do this
> Always convert with `crowdstrike_falcon`, rewrite path conditions on parent images into file names, and treat any converted query without `#event_simpleName` in it as broken. Deploy with the `crowdstrike_correlation_rule` Terraform resource.

Falcon already ships thousands of behavioural detections, so the reason to bring Sigma to a Falcon tenant is the part of your environment they cannot know about. That means the admin tool only your helpdesk runs, the service account that should never spawn a shell, and the SigmaHQ rule written last month for an intrusion you want to check against. Next-Gen SIEM stores the sensor's raw telemetry in LogScale, in the `base_sensor` repository, and the [CrowdStrike backend](https://github.com/SigmaHQ/pySigma-backend-crowdstrike) turns a Sigma rule into a CrowdStrike Query Language (CQL) filter that runs over it.

Falcon telemetry looks nothing like Sysmon, though. A process start is a `ProcessRollup2` event, the image path is in `ImageFileName` as a `\Device\HarddiskVolume3\...` path, and the parent is known only by its file name. The `crowdstrike_falcon` [pipeline](/docs/pipelines) handles that translation, and most of this page is about where it stops.

## Converting with the Falcon pipeline

The rule below is SigmaHQ's [whoami /all rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml), a common first command once an intruder has a shell on a host. The first tab converts it with the Falcon pipeline and the second with no pipeline at all, so you can compare the two.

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

With the pipeline, the query starts with `event_platform=/^Win$/i` and a `#event_simpleName` tag filter for `ProcessRollup2` and `SyntheticProcessRollup2`, which is what keeps LogScale from scanning every event type in the repository. `Image` becomes `ImageFileName` and `OriginalFileName` becomes `OriginalFilename` with a lowercase n, a difference you would otherwise find after a week of missed alerts.

Without the pipeline, the query searches fields called `Image` and `CommandLine`, which no Falcon event has. LogScale does not complain about a filter on a field that does not exist, so the rule deploys, runs every hour and never fires. I treat a missing `#event_simpleName` as a conversion failure for that reason.

## Reading OR before AND

Look at the end of the Falcon query, where the `windash` values follow the image group without brackets. In most languages that would match any process with ` /all` in its command line, but CQL gives `or` a higher precedence than `and`, so `a b or c` means `a and (b or c)`. The backend knows this and writes the query correctly.

The precedence bites when you hand-edit a converted query in the console. Appending `or ParentBaseFileName=/^cmd\.exe$/i` to the end of that query widens the last group only, which is rarely what you meant. I add brackets around anything I change by hand, even where CQL does not need them, so that the next reader does not need to know the precedence rule either.

## Paths that Falcon does not record

The Falcon pipeline refuses some rules outright. Process events carry only the parent's file name in `ParentBaseFileName`, and network and registry events carry only `ContextBaseFileName`. Any condition on a full parent path, or on a full image path outside process events, therefore stops the conversion with "Only file name of image is available".

Before reading on, switch the rule below to the Falcon target and try to make it convert without losing what it detects.

```sigma live targets="log_scale@crowdstrike_falcon" [Office spawning a shell, broken]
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

The rule only cares about Office as the parent, so the fix is to name the Office binaries instead of their install folder. The pipeline turns `ParentImage|endswith` into an exact match on `ParentBaseFileName`, which Falcon does record.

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

You lose one thing with that fix. A `winword.exe` copied to `C:\Users\Public` now matches as well, which for this rule is a feature, but for a rule whose filter excludes a vendor's install folder it opens a hole. When a filter needs a path, I move it into a [filter file](/docs/pipelines/filters) on `ImageFileName`, which does hold the full device path.

## Twenty SigmaHQ rules

I converted twenty SigmaHQ rules from the Windows, Linux and AWS folders with backend 4.0.0 and the Falcon pipeline. Thirteen produced a query that runs against Falcon telemetry. The other seven split into two groups, and the second group is the one to worry about.

| Result | Rules | Cause |
|---|---|---|
| Conversion error | `net_connection_win_rdp_outbound_over_non_standard_tools`, `registry_set_asep_reg_keys_modification_currentversion` | `Image` path on a network or registry event |
| Conversion error | `proc_creation_win_rundll32_no_params` | `ParentImage\|contains` on a folder |
| Conversion error | `aws_iam_backdoor_users_keys` | `fieldref` with `contains`, which the backend does not support |
| Converts, never matches | `create_remote_thread_win_susp_relevant_source_image`, `proc_access_win_lsass_memdump`, `win_security_susp_rc4_kerberos` | The pipeline has no mapping for the category, so `SourceImage`, `TargetImage` and `EventID` pass through untouched |

The errors are easy to live with because CI catches them. The three silent rules are worse, because a `sigma convert` in CI succeeds and the queries look plausible. Those rules need rewriting by hand against Falcon's own event types, because no mapping turns Sysmon event 10 into something Falcon records. I fail the build on any Falcon query without `#event_simpleName`, using a single `grep -L` over the output folder in [CI](/docs/ci).

## Deploying as correlation rules

Next-Gen SIEM runs scheduled queries as correlation rules, and CrowdStrike maintains a [Terraform provider](https://github.com/CrowdStrike/terraform-provider-crowdstrike) with a `crowdstrike_correlation_rule` resource. A `template` postprocessing step can wrap each converted query in that resource, so a folder of Sigma rules becomes a folder of `.tf` files that `terraform plan` can review.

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

The heredoc matters because CQL regexes are full of backslashes, and a heredoc passes them through without the double escaping a quoted HCL string would need. The provider's [resource documentation](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/docs/resources/correlation_rule.md) sets the other constraints. `start_on` must be at least 15 minutes in the future when the rule is created, the interval cannot be shorter than five minutes, the lookback can reach 168 hours, and every rule needs at least one notification marked `is_guardrail`.

That guardrail is worth planning for. The platform deactivates a rule that produces more than 50 outcomes per run when it runs more than once a day, and the guardrail notification is how you find out. A noisy SigmaHQ rule deployed on Monday can therefore be switched off by Tuesday with no alert in your queue, so I send guardrail notifications to the detection engineering channel rather than to the security operations centre (SOC).

I set the lookback 15 minutes longer than the interval, so an event that reaches the cloud late still falls inside the next window. The [late events](/docs/splunk#late-events) section on the Splunk page explains the overlap, and the provider's `use_ingest_time` flag is the other way to handle it, at the cost of alert timestamps that no longer match the host.

## Falcon Data Replicator exports

Some teams do not hunt in Next-Gen SIEM at all, and instead replicate Falcon telemetry to S3 with Falcon Data Replicator (FDR) and query it in their own lake. The backend ships a `crowdstrike_fdr` pipeline for that case, which differs from the Falcon one mainly in writing `event_simpleName` as a plain field instead of a `#` tag. Use it when the destination is LogScale fed from FDR. For SQL over the same files, the [data lake guide](/docs/datalake) maps the fields in a page pipeline instead.

## References

- [pySigma CrowdStrike backend](https://github.com/SigmaHQ/pySigma-backend-crowdstrike)
- [Terraform: crowdstrike_correlation_rule](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/docs/resources/correlation_rule.md)
- [CrowdStrike Terraform provider](https://github.com/CrowdStrike/terraform-provider-crowdstrike)
- [SigmaHQ: whoami /all execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml)
- [CQL operator precedence](https://library.humio.com/crowdstrike-query-language/syntax-operators.html)
