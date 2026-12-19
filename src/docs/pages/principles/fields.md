---
icon: pipeline
title: Check your field names
description: Confirm that every field a rule names exists in your SIEM under that name, and check again after each agent or parser update.
---

The same process start is stored under different field names in each SIEM, and sometimes under different names in two versions of one agent. A rule that names a field your index doesn't hold still converts and still runs. It matches nothing and reports no error, so a wrong field name looks the same as a quiet network.

> [!TIP] Do this
> 1. Convert every rule with a [pipeline](/docs/pipelines) for your SIEM, including Splunk, where the raw Sysmon names only work if your add-on keeps them.
> 2. End the pipeline with the [unknown-field guard](/docs/pipelines#failing-on-unknown-fields) and the [allow-list](/docs/pipelines#allow-listing-fields) of fields your index holds.
> 3. After every agent, parser or schema update, count how often each key field is empty, per source, and compare with the week before.

## One rule, three schemas

The rule below uses the field names Sysmon writes. Read how each target spells the three fields.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="8-10"
title: certutil downloads a file
id: 6b0d5c1e-2f4a-4c8e-9a71-0d3e5b8c2f10
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: 'urlcache'
    User: 'CONTOSO\svc-deploy'
  condition: selection
level: medium
```

Splunk with no pipeline keeps `Image`, `CommandLine` and `User`, which is right only if your Sysmon add-on keeps Sysmon's names. The `ecs_windows` pipeline turns them into `process.executable`, `process.command_line` and `user.name`. The `microsoft_xdr` pipeline writes `FolderPath` and `ProcessCommandLine`, and it splits the user into `AccountName` and `AccountDomain`.

The ES|QL query compares `user.name` with the whole `contoso\svc-deploy`. ECS defines `user.name` as the short login name and keeps the domain in `user.domain`, so if your agent follows ECS, that clause matches no event, and the rule stays silent with no error. Upload a sample of your own process events in the [Studio](/), which lists the rule fields your data doesn't have, and check which form `user.name` holds before you trust any rule on `User`.

> [!WARNING] Agent versions change names too
> A new agent version or a rewritten parser can rename or stop populating a field your rules depend on. Treat agent, parser and schema updates as changes to every rule that reads that source.

## Catching a wrong name at conversion

A pipeline renames the fields it knows and passes every other name through unchanged, so a typo such as `CmdLine` converts without a warning. [Pipelines](/docs/pipelines#failing-on-unknown-fields) shows the `strict_field_mapping_failure` step that stops the conversion on an unmapped field, and the `detection_item_failure` allow-list that stops it on a mapped field your index doesn't hold. Add both to every pipeline in your repository, and let [CI](/docs/ci) fail the pull request.

## Checking fields after an update

The guard catches names at conversion time. It can't tell you that the agent stopped filling a field last Tuesday. For that, run one search per source after each agent or parser rollout.

| Step | Detail |
| --- | --- |
| Pick the key fields | The fields your rules on that source read most, such as the command line, parent image and user for process events |
| Count empty values | Per hour, per source, the share of events where each key field is missing or empty |
| Compare | The same hours a week earlier, before the rollout |
| Act | A share that jumps after the rollout is a parser or agent change, so open a ticket against the source before tuning any rule |

Run it in your SIEM's own language, as missing and empty are stored differently per platform. [Source health](/docs/principles/source-health) turns the same count into a standing alert, next to volume and lag.

For a managed platform team the vendor changes the schema on the vendor's release schedule, so run the check whenever the vendor's release notes mention a table your rules read. A team with a self-built pipeline owns the parsers, so it can run the check in the parser's own CI before the change reaches production.

## References

- [pySigma: processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [Elastic Common Schema: user fields](https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
- [Microsoft: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Sysmon: event ID 1, process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
