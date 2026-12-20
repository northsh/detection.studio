# SentinelOne

> Convert Sigma to Deep Visibility and PowerQuery, and know which SigmaHQ rules the two SentinelOne backends refuse, and which conditions PowerQuery widens from endswith to contains.

Source: https://detection.studio/docs/sentinelone

> [!TIP] Do this
> Use the `sentinel_one_pq` target, do not add the `sentinelone` pipeline on top of it, and rewrite any rule whose meaning depends on `startswith` or `endswith` with an anchored `|re` before you deploy it. Expect to fork about half of the SigmaHQ Windows rules.

SentinelOne has two query languages and pySigma has a backend for each. The [Deep Visibility backend](https://github.com/7RedViolin/pySigma-backend-sentinelone) (`sentinel_one`) writes the older S1QL syntax with `containsCIS` and `endswithCIS`. The [PowerQuery backend](https://github.com/7RedViolin/pySigma-backend-sentinelone-pq) (`sentinel_one_pq`) writes the pipe-based language of the Singularity Data Lake, with dotted field names such as `tgt.process.cmdline`. Both come from the same author and share one field list.

Both backends also apply their own field mapping before anything else runs, which shapes the rest of this page. You don't choose a [pipeline](https://detection.studio/docs/data-quality/field-mapping) in the Studio, and if you add the `sentinelone` pipeline by hand, it maps the fields twice and fails on `EndpointOS`. The same ordering means your page pipeline can't rename a field before the backend checks it. When your rule uses a field the backend doesn't know, you'll have to fix the rule itself.

## Anchors that become contains

The rule below is a shortened version of SigmaHQ's [rundll32 without parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml). Rundll32 started without a DLL or an export is a classic sign of process injection, because Cobalt Strike and similar tools use it as a sacrificial host process. The whole rule rests on the command line ending right after the binary name.

```sigma live tutorial targets="sentinel_one_pq,sentinel_one" [Rundll32 without arguments, broken]
title: Rundll32 without arguments
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|endswith:
      - '\rundll32.exe'
      - '\rundll32'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "A beacon spawns rundll32 with no arguments to inject into", "CommandLine": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": false, "_note": "Control Panel opens a settings page through rundll32", "CommandLine": "C:\\Windows\\System32\\rundll32.exe shell32.dll,Control_RunDLL desk.cpl"}
]
```

The test events pass because they check the Sigma rule, which is correct. Now open the PowerQuery tab. Backend 0.1.6 writes `startswith`, `endswith` and `contains` all as `contains`, so the query matches the Control Panel event too, along with every other rundll32 on every endpoint. The Deep Visibility tab keeps `endswithCIS` and has no such problem.

Before reading on, try to change the rule so that the PowerQuery output only matches a command line that ends with rundll32.

The backend writes the `re` modifier as PowerQuery's `matches`, and a regex can carry its own anchor. `(?i)` keeps the match case-insensitive the way Sigma's `endswith` is. `\x22?` allows the closing quote that appears when the path was quoted, which saves you writing a literal `"` that backend 0.1.6 does not escape inside a regex.

```sigma live targets="sentinel_one_pq,sentinel_one" focus="7" [Rundll32 without arguments, fixed]
title: Rundll32 without arguments
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|re: '(?i)\\rundll32(\.exe)?\x22?$'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "A beacon spawns rundll32 with no arguments to inject into", "CommandLine": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": true, "_note": "The same, with the path in quotes", "CommandLine": "\"C:\\Windows\\System32\\rundll32.exe\""},
  {"_expect": false, "_note": "Control Panel opens a settings page through rundll32", "CommandLine": "C:\\Windows\\System32\\rundll32.exe shell32.dll,Control_RunDLL desk.cpl"}
]
```

This was not run against a live console, so check one thing before you trust it. PowerQuery's regex engine has to accept the inline `(?i)` flag, and if your tenant rejects it, a character class such as `[Rr][Uu][Nn]` is the clumsy fallback. The same problem hits every `startswith` in a filter, such as `C:\Program Files\` turning into a `contains`. The damage is smaller there, because a filter that is too broad only hides alerts you might have wanted.

## Twenty SigmaHQ rules

The same twenty SigmaHQ rules were converted with both backends, version 0.1.3 for Deep Visibility and 0.1.6 for PowerQuery. Each backend converted ten and refused ten, and they refused the same ten, because both reject any field outside their shared list.

| Field the backend refused | Rules |
|---|---|
| `OriginalFileName` | `proc_creation_win_certutil_download`, `proc_creation_win_net_user_add`, `proc_creation_win_susp_shadow_copies_deletion`, `proc_creation_win_whoami_all_execution` |
| `SourceImage`, `TargetImage` | `create_remote_thread_win_susp_relevant_source_image`, `proc_access_win_lsass_memdump` |
| `ScriptBlockText` | `posh_ps_potential_invoke_mimikatz` |
| `Initiated` | `net_connection_win_rdp_outbound_over_non_standard_tools` |
| `EventID` | `win_security_susp_rc4_kerberos` |
| `eventSource` | `aws_iam_backdoor_users_keys` |

The `OriginalFileName` row costs the most. SigmaHQ writes almost every process rule as `Image|endswith` or `OriginalFileName`, so the [renamed binary](https://detection.studio/docs/deeper/renamed) branch blocks the whole rule. The fix is to delete the `OriginalFileName` item and keep the image check. Keep that edited copy in a `sentinelone/` folder of overrides that CI converts in place of the upstream file, so a [pack upgrade](https://detection.studio/docs/detection-as-code#repository-layout) shows the diff instead of undoing the edit.

The refusals are honest failures that CI catches. The anchors from the previous section are not. Of the ten rules that converted for PowerQuery, three depend on an anchor for their meaning. The first is `rundll32_no_params`, the rule from the previous section. Another is the netcat reverse shell rule, whose `endswith '/nc'` becomes `contains "/nc"` and so matches `/usr/bin/ncdu`, a disk usage tool. The third is the Word side-loading rule, whose `startswith` filter on the Office folder now excludes any path that contains it.

When you convert a batch, the error message for each refused rule lists the invalid fields of every rule refused before it in the same run, so `whoami_all_execution` can report `ScriptBlockText` even though it does not use it. Read the first field in each message and ignore the rest.

## Deep Visibility or PowerQuery

SentinelOne has been moving its query experience onto the Singularity Data Lake, which speaks PowerQuery. You're better off converting for PowerQuery and accepting the anchor problem. It's visible in the query text, and a `grep` over the converted output for `contains` in a rule that uses `endswith` finds every case.

The Deep Visibility backend keeps the anchors, but it writes Windows paths with single backslashes, such as `"\bash.exe"`, where PowerQuery writes `"\\bash.exe"`. Test one rule with a backslash in your own console before you convert a whole pack for S1QL, because the escaping your tenant expects could not be confirmed.

## Getting rules into the console

Neither backend writes a deployable rule. Their `json` output format gives a list of objects with `query`, `title`, `id` and `description` for each rule. That is enough input for a short script against the SentinelOne management API that creates custom detection rules. SentinelOne's API documentation was not reachable from here, so this page does not show an untested request body.

```bash
uvx --from sigma-cli --with pysigma-backend-sentinelone-pq==0.1.6 \
  sigma convert -t sentinel_one_pq -f json rules/ > s1-rules.json
```

Whatever pushes the rules, run it from [CI](https://detection.studio/docs/detection-as-code/deployment) on merge, and keep the Sigma `id` in the console rule's name or description. When a rule fires, that ID is the only link from the alert back to the file, its tests and its history in Git.

Before your script creates a detection, run each converted query in the console's PowerQuery search over the last 30 days and note the row count beside the rule in your pull request. A rule that returns hundreds of rows a day goes back for a [filter](https://detection.studio/docs/filtering) before it ships. The anchor problem shows up here as well, as a `contains` that should have been `endswith` pulls in processes your test events left out. A rule that returns nothing over 30 days is fine, as long as its [test events](https://detection.studio/docs/detection-as-code/testing#events-to-test-with) prove it can match.

## References

- [pySigma SentinelOne PowerQuery backend](https://github.com/7RedViolin/pySigma-backend-sentinelone-pq)
- [pySigma SentinelOne Deep Visibility backend](https://github.com/7RedViolin/pySigma-backend-sentinelone)
- [SigmaHQ: rundll32 without parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [SigmaHQ: netcat reverse shell on Linux](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_netcat_reverse_shell.yml)
- [SentinelOne: PowerQuery brings new data analytics capabilities to Singularity XDR](https://www.sentinelone.com/blog/powerquery-brings-new-data-analytics-capabilities-to-singularity-xdr/)
- [SentinelOne: 7 practical tips to find and stop threats faster](https://www.sentinelone.com/blog/soc-team-power-up-7-practical-tips-to-find-and-stop-threats-faster-with-sentinelone/)
