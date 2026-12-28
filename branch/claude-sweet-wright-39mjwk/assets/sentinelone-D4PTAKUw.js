var e=`---
icon: hunt
title: SentinelOne
description: Convert Sigma to PowerQuery, read the operators SentinelOne treats differently, and post the result as a custom detection rule.
badges: ["windows / process_creation", "PowerQuery"]
---

> [!TIP] Page summary
> Use the \`sentinel_one_pq\` target, do not add the \`sentinelone\` pipeline on top of it, and convert in the Studio, because the released backend writes filters that return no rows. Expect to fork about half of the SigmaHQ Windows rules.

SentinelOne has two query languages and pySigma has a backend for each. The [PowerQuery backend](https://github.com/7RedViolin/pySigma-backend-sentinelone-pq) (\`sentinel_one_pq\`) writes the pipe-based language of the Singularity Data Lake, with dotted field names such as \`tgt.process.cmdline\`. The [Deep Visibility backend](https://github.com/7RedViolin/pySigma-backend-sentinelone) (\`sentinel_one\`) writes the older S1QL 1.0 syntax with \`containsCIS\` and \`endswithCIS\`.

Both apply their own field mapping before anything else runs. You don't choose a [pipeline](/docs/data-quality/field-mapping) in the Studio, and if you add the \`sentinelone\` pipeline by hand, it maps the fields twice and fails on \`EndpointOS\`. Your page pipeline can't rename a field before the backend checks it either, so when a rule uses a field the backend doesn't know, you'll have to fix the rule itself.

## Reading the converted query

Rundll32 started without a DLL or an export is a classic sign of process injection, because Cobalt Strike and similar tools use it as a sacrificial host process. The rule below is a shortened version of SigmaHQ's [rundll32 without parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml), and it rests on the command line ending right after the binary name.

\`\`\`sigma live targets="sentinel_one_pq,sentinel_one" focus="7-14" [Rundll32 without arguments]
title: Rundll32 without arguments
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|endswith:
      - '\\rundll32.exe'
      - '\\rundll32.exe"'
      - '\\rundll32'
  filter_main_kiosk:
    ParentImage: 'C:\\Program Files\\Contoso Kiosk\\shell.exe'
  condition: selection and not filter_main_kiosk
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Rundll32 as a sacrificial process", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\update.exe"},
  {"_expect": true, "_note": "The same with a quoted path", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\update.exe"},
  {"_expect": false, "_note": "Opening a Control Panel item", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "The kiosk shell, which starts it bare", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso Kiosk\\\\shell.exe"}
]
\`\`\`

PowerQuery's operators disagree with each other about case, and you'll need to know which is which before you edit a converted query by hand. SentinelOne publishes the list in its [syntax reference](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/powerquery/references/syntax-and-operators.md).

| Sigma | PowerQuery | Case |
|---|---|---|
| Plain value | \`in:anycase ("a", "b")\` | Ignored. A bare \`=\` or \`in\` compares it. |
| \`contains\` | \`contains\` | Ignored |
| \`startswith\`, \`endswith\` | \`starts_with\`, \`ends_with\` | Ignored |
| \`cased\` | \`:matchcase\` on any of the three above | Compared |
| \`re\` | \`matches:matchcase\` | Compared. \`re\\|i\` becomes a plain \`matches\`. |
| A \`*\` inside a value | \`matches\` with an anchored regex | Ignored. \`=\` treats the \`*\` as a character. |

## Negation without brackets

An analyst adds an exclusion to the query in the console and the hunt goes quiet. Before reading on, try to find the reason in the second line.

\`\`\`text
event.type = "Process Creation" and tgt.process.image.path ends_with "\\\\rundll32.exe"
and not src.process.name contains "shell.exe"
\`\`\`

> [!SUCCESS]- Show the answer
> \`not\` binds to \`src.process.name\` before \`contains\` does, so PowerQuery negates the field and the query returns no rows and no error. Put brackets around the comparison.
>
> \`\`\`text
> and !(src.process.name contains "shell.exe")
> \`\`\`

> [!WARNING] sigma-cli writes that query
> Backend 0.1.6 leaves the brackets out whenever a [filter](/docs/filtering) holds a single condition, so the rule can't fire. It also writes \`startswith\` and \`endswith\` as \`contains\`, which makes the \`/nc\` in SigmaHQ's netcat rule match \`/usr/bin/ncdu\`, and it compares plain values with their case. The queries on this site are corrected. Until a fixed version is out, convert in the [Studio](/).

## Twenty SigmaHQ rules

The same twenty SigmaHQ rules were converted with both backends, version 0.1.3 for Deep Visibility and 0.1.6 for PowerQuery. Each backend converted ten and refused the same ten, because both reject any field outside their shared list.

| Field the backend refused | Rules |
|---|---|
| \`OriginalFileName\` | \`proc_creation_win_certutil_download\`, \`proc_creation_win_net_user_add\`, \`proc_creation_win_susp_shadow_copies_deletion\`, \`proc_creation_win_whoami_all_execution\` |
| \`SourceImage\`, \`TargetImage\` | \`create_remote_thread_win_susp_relevant_source_image\`, \`proc_access_win_lsass_memdump\` |
| \`ScriptBlockText\` | \`posh_ps_potential_invoke_mimikatz\` |
| \`Initiated\` | \`net_connection_win_rdp_outbound_over_non_standard_tools\` |
| \`EventID\` | \`win_security_susp_rc4_kerberos\` |
| \`eventSource\` | \`aws_iam_backdoor_users_keys\` |

The \`OriginalFileName\` row costs the most. SigmaHQ writes almost every process rule as \`Image|endswith\` or \`OriginalFileName\`, so the [renamed binary](/docs/deeper/renamed) branch blocks the whole rule. Delete the \`OriginalFileName\` item, keep the image check, and store the edited copy in a \`sentinelone/\` folder of overrides that CI converts in place of the upstream file, so that a [pack upgrade](/docs/detection-as-code#repository-layout) shows you the diff instead of undoing the edit.

When you convert a batch in sigma-cli, the error for each refused rule lists the invalid fields of every rule refused before it in the same run, so \`whoami_all_execution\` can report \`ScriptBlockText\` even though it does not use it. Read the first field in each message and ignore the rest.

## Deploying as custom detection rules

A single-event rule takes one filter with no pipes in it, which is what the backend writes. SentinelOne evaluates it on each event as it arrives and sets the alert's asset from that event. The pipeline below wraps the query in the [body the API expects](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/detection-rule-types.md).

\`\`\`sigma live targets="sentinel_one_pq" stacked [Custom detection rule]
title: Whoami all
id: c248c896-e412-4279-8c15-1c558067b6fa
description: Detects whoami.exe enumerating the current token, groups and privileges.
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\whoami.exe'
    CommandLine|contains|windash: ' -all'
  condition: selection
level: medium
\`\`\`
\`\`\`yaml pipeline target="sentinel_one_pq" focus="8-22"
name: SentinelOne custom detection rule
priority: 100
allowed_backends: [sentinel_one_pq]
postprocessing:
  - id: custom_detection_body
    type: template
    template: |-
      {
        "data": {
          "name": {{ rule.title | tojson }},
          "description": {{ ((rule.description or "") ~ " Sigma: " ~ rule.id) | tojson }},
          "queryType": "events",
          "queryLang": "2.0",
          "severity": "{{ rule.level.name | capitalize if rule.level and rule.level.name != 'INFORMATIONAL' else 'Low' }}",
          "status": "Disabled",
          "expirationMode": "Permanent",
          "treatAsThreat": "UNDEFINED",
          "networkQuarantine": false,
          "s1ql": {{ query | tojson }}
        },
        "filter": {"siteIds": ["<siteId>"]}
      }
\`\`\`

Keep \`queryLang\` in the body. A rule posted without it is stored as version 1.0, where \`ends_with\` matches nothing. For the same reason, a query from the Deep Visibility backend won't fire in a 2.0 rule. A Sigma rule with a \`fields\` list gets a \`| columns\` stage at the end, so remove the list or the API refuses the pipe.

1. Open your rules in the [Studio](/), add the pipeline, run Convert all rules and download the single file. It is a JSON array with one body per rule.
2. Post each body from [CI](/docs/detection-as-code/deployment) on merge. The rules arrive as drafts.
3. Search the console for each query over the last 30 days. If it returns hundreds of rows a day, the rule goes back for a [filter](/docs/filtering).
4. Enable the rules that pass with \`PUT /web/api/v2.1/cloud-detection/rules/enable\`, then wait for the status \`Active\`, which can take an hour. A single-event rule only sees events that arrive after that.

\`\`\`bash
jq -c '.[]' s1-rules.json | while read -r body; do
  curl -sS --fail-with-body -X POST "$S1_CONSOLE/web/api/v2.1/cloud-detection/rules" \\
    -H "Authorization: ApiToken $S1_TOKEN" -H 'Content-Type: application/json' -d "$body"
done
\`\`\`

The pipeline adds the Sigma \`id\` to the description because it is the only link from an alert back to the file, its tests and its history in Git. These steps follow SentinelOne's published reference and have not been run against a live console.

## References

- [SentinelOne: PowerQuery syntax and operators](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/powerquery/references/syntax-and-operators.md)
- [SentinelOne: Custom detection rule types](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/detection-rule-types.md)
- [SentinelOne: Deploying and enabling rules through the API](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/powerquery/references/detection-rules.md)
- [pySigma SentinelOne PowerQuery backend](https://github.com/7RedViolin/pySigma-backend-sentinelone-pq)
- [pySigma SentinelOne Deep Visibility backend](https://github.com/7RedViolin/pySigma-backend-sentinelone)
- [SigmaHQ: rundll32 without parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [SigmaHQ: netcat reverse shell on Linux](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_netcat_reverse_shell.yml)
`;export{e as default};
//# sourceMappingURL=sentinelone-D4PTAKUw.js.map