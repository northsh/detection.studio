# DNS tunnelling

> Catch data and commands hidden in DNS names with a label-length regex and a distinct-name count per process.

Source: https://detection.studio/docs/deeper/dns-tunnelling

> [!TIP] Page summary
> - Alert on any DNS query with a label of 50 or more characters: `QueryName|re: '[^.]{50,}'`.
> - Exclude the few services that put hashes in DNS names with a [filter file](https://detection.studio/docs/filtering) that anchors on the parent domain.
> - Count distinct names per host and process with a `value_count` correlation to catch tunnels that keep labels short.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows DNS queries](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-22-dnsevent-dns-query) | Sysmon event 22: a process runs a DNS query, whether it succeeds, fails or is answered from cache | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 22, or an EDR sensor |

## DNS tunnel traffic

Even if you block most outbound connections, your resolvers probably still need to reach the internet. That gives you a reason to check DNS queries for signs of a tunnel.

The malware encodes data into the labels of names under a domain the attacker controls. The attacker's name server decodes each query as it arrives. Every name is new, so no cache answers it and the resolver forwards each one.

Sigma can't measure randomness directly with an entropy function. Compare the length of individual labels with the number of distinct names in the table below.

| Shape | Example | Sigma tool |
| --- | --- | --- |
| Long labels | `6d7967...f0.t.example.com`, a label near the 63-character limit | `re` on `QueryName` |
| Many distinct names | Hundreds of short names under one parent in minutes | `value_count` correlation |

SigmaHQ has no generic length rule. You'll build one on this page. Its closest rules match tool names ([DNS Exfiltration and Tunneling Tools Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_dns_exfiltration_tools_execution.yml)) and padding in base64 ([Suspicious DNS Query with B64 Encoded String](https://github.com/SigmaHQ/sigma/blob/master/rules/network/dns/net_dns_susp_b64_queries.yml)). Splunk's [DNS Query Length With High Standard Deviation](https://github.com/splunk/security_content/blob/develop/detections/network/dns_query_length_with_high_standard_deviation.yml) measures whole-name length against the mean, which needs SPL a Sigma rule cannot express. This is [T1071.004](https://attack.mitre.org/techniques/T1071/004/).

## The first try

Encoded data makes for long labels. The first rule to try looks for a long lowercase label at the start of the name. It reads Sysmon event 22 (`dns_query`), which covers lookups made through Windows. A tool that builds its own DNS packets needs the same rule on resolver or Zeek logs.

```sigma live exercise focus="6-8"
title: DNS query with a long encoded label
logsource:
  product: windows
  category: dns_query
detection:
  selection:
    QueryName|re: '^[a-z0-9]{50,}\.'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An implant sends hex-encoded data in the first label", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "6d79207365637265742066696c652069732068657265206e6f772061.t.example.com"},
  {"_expect": true, "_note": "An implant puts a sequence number in front of the data label", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "0a1f.6d79207365637265742066696c652069732068657265206e6f772062.t.example.com"},
  {"_expect": true, "_note": "An implant sends base32 data in uppercase", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "NV4SA43FMNZGK5BAMZUWYZJANFZSA2DFOJSSA3TPO4QGCYTDMRSWMZ3I.t.example.com"},
  {"_expect": false, "_note": "A browser resolves the intranet", "Image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "QueryName": "intranet.contoso.com"}
]
```

Two of the three tunnel queries pass unseen. Before reading on, try to change the regex so it finds a long label anywhere in the name, in any case.

## Any long label

> [!SUCCESS]- Show the answer
> Remove the anchor and the character class. Each one lets a tunnel through. The anchor `^` ties the match to the first label, so the encoder only needs one short label in front to step past it. The class `[a-z0-9]` misses uppercase base32, because the `re` modifier is case-sensitive unless you add `|i`. A run of 50 characters that are not dots is one label of 50 or more, wherever it is in the name and whatever alphabet it uses.
>
> Some security products send long labels too. They look up file reputation by encoding a hash into a DNS name. The filter uses `reputation.example.net` as a stand-in for one, so take the real domain from your product's documentation. The filter anchors on the end of the name. An attacker who copies the vendor's domain into the middle of their own name still alerts.

```sigma live focus="7-8"
title: DNS query with a long label
id: 6a1d3f80-9c27-4e5b-b14a-7f2e0c8d5b31
logsource:
  product: windows
  category: dns_query
detection:
  selection:
    QueryName|re: '[^.]{50,}'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An implant sends hex-encoded data in the first label", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "6d79207365637265742066696c652069732068657265206e6f772061.t.example.com"},
  {"_expect": true, "_note": "An implant puts a sequence number in front of the data label", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "0a1f.6d79207365637265742066696c652069732068657265206e6f772062.t.example.com"},
  {"_expect": true, "_note": "An implant sends base32 data in uppercase", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "NV4SA43FMNZGK5BAMZUWYZJANFZSA2DFOJSSA3TPO4QGCYTDMRSWMZ3I.t.example.com"},
  {"_expect": false, "_note": "A browser resolves the intranet", "Image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "QueryName": "intranet.contoso.com"},
  {"_expect": false, "_note": "The antivirus agent checks a file hash against its vendor's reputation service", "Image": "C:\\Program Files\\Contoso AV\\scanner.exe", "QueryName": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fc.reputation.example.net"},
  {"_expect": true, "_note": "An attacker hides the vendor domain in the middle of a tunnel name", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "6d79207365637265742066696c652069732068657265206e6f772063.reputation.example.net.t.example.com"}
]
```
```yaml filter focus="8-9"
title: Security vendor reputation lookups
logsource:
  product: windows
  category: dns_query
filter:
  rules:
    - 6a1d3f80-9c27-4e5b-b14a-7f2e0c8d5b31 # DNS query with a long label
  selection:
    QueryName|endswith: '.reputation.example.net'
  condition: not selection
```

Run the label rule over 30 days of your own resolver logs before deploying it. Add each vendor you find to the filter with its parent domain. Expect some cloud storage names as well, because an S3 bucket name can run to 63 characters and becomes one label. The rule belongs at `medium`, routed to triage.

## Short labels, many names

If the length rule stays quiet, check how many distinct names one process looks up in a short window. A tunnel can use shorter labels, but that means sending more queries. The correlation below counts distinct `QueryName` values per host and process. It excludes browsers first because a few busy pages can take them past the threshold.

```sigma live focus="7-14,18-28"
title: DNS query from a non-browser process
name: dns_query_non_browser
logsource:
  product: windows
  category: dns_query
detection:
  selection:
    QueryName|contains: '.'
  filter_browser:
    Image|endswith:
      - '\chrome.exe'
      - '\msedge.exe'
      - '\firefox.exe'
  condition: selection and not filter_browser
level: informational
---
title: Many distinct DNS names from one process
correlation:
  type: value_count
  rules:
    - dns_query_non_browser
  group-by:
    - Computer
    - Image
  timespan: 5m
  condition:
    field: QueryName
    gte: 200
level: medium
```
```json events
[
  {"_expect": true, "_note": "An implant resolves one short name in a long run under one parent domain", "Computer": "ws01.contoso.com", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "a91f.c3.t.example.com"},
  {"_expect": true, "_note": "An implant resolves the next short name in the same run", "Computer": "ws01.contoso.com", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "b02e.c3.t.example.com"},
  {"_expect": false, "_note": "A browser resolves a content delivery network host", "Computer": "ws01.contoso.com", "Image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "QueryName": "static.contoso.com"}
]
```
```json replay
[
  {"note": "An implant resolves 200 different names in 200 seconds", "alert": true, "every": "1s", "events": [
    {"_times": 200, "Computer": "ws01.contoso.com", "Image": "C:\\Windows\\System32\\rundll32.exe", "QueryName": "{n}.c3.t.example.com"}
  ]},
  {"note": "An updater resolves the same name 300 times", "alert": false, "every": "1s", "events": [
    {"_times": 300, "Computer": "ws01.contoso.com", "Image": "C:\\Program Files\\Contoso\\Updater\\updater.exe", "QueryName": "updates.contoso.com"}
  ]}
]
```

Tune `gte` and `timespan` from a week of your own data. Software updaters and endpoint agents are the usual top talkers, and they belong in `filter_browser` under a better name. The `ecs_windows` pipeline leaves `Computer` unmapped (`winlog.event_data.Computer`), so in Elastic group by `host.name` instead. Sysmon has no field for the parent domain, so this counts per process across all domains. If your DNS source has a registered-domain field, add it to `group-by` so each count covers one parent domain, and lower the threshold to match.

## Hunting tips

Count `NULL`, `TXT` and private-range queries per client as a cheap second rule that doesn't depend on label length. Tunnel tools pick the record types that carry the most data back, and those are rare in normal traffic. The iodine README names `NULL` and `PRIVATE` (type 65399) as its preferred query types for downstream bandwidth, falling back through `TXT`, `SRV`, `MX`, `CNAME` and `A`. Your resolver logs need to record the query type, as Zeek's `dns.log` does in `qtype_name`.

Queries from dnscat2's direct mode bypass your resolver. They're missing from resolver logs. The mode is for operators without their own domain. The client sends queries straight to the attacker's server on UDP port 53. Every name starts with the static tag `dnscat.` instead of ending in a registered domain. Alert on outbound port 53 from any host other than your resolvers in firewall or flow logs. Match the `dnscat.` prefix on any network sensor that parses DNS.

## Testing with Atomic Red Team

The first [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) sends TXT queries with labels that grow to 63 characters. The label rule should alert once they reach 50. The second looks up about a thousand short random names under one domain, which only the distinct-name count should catch. Both use `nip.io`, a public DNS service, so expect the queries to leave your network.

```powershell
$longLabels = 'fef31710-223a-40ee-8462-a396d6b66978'
$manyNames = '1700f5d6-5a44-487b-84de-bc66f507b0a6'
Invoke-AtomicTest T1071.004 -TestGuids $longLabels -GetPrereqs
Invoke-AtomicTest T1071.004 -TestGuids $longLabels
Invoke-AtomicTest T1071.004 -TestGuids $manyNames
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [DNS Long Domain Query](https://detection.studio/labs/replay?test=T1071.004-3) | 1, up to medium |
| [DNS Large Query Volume](https://detection.studio/labs/replay?test=T1071.004-1) | 1, up to medium |
| [DNS C2](https://detection.studio/labs/replay?test=T1071.004-4) | 8, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Suspicious Cobalt Strike DNS Beaconing - Sysmon](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/dns_query/dns_query_win_mal_cobaltstrike.yml) | SigmaHQ/sigma | Sysmon event 22 names that start `aaa.stage.` or `post.1`, prefixes known from Cobalt Strike DNS beacons |
| [Suspicious Cobalt Strike DNS Beaconing - DNS Client](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/dns_client/win_dns_client_mal_cobaltstrike.yml) | SigmaHQ/sigma | The same prefixes from DNS Client event 3008, for hosts without Sysmon |
| [Cobalt Strike DNS Beaconing](https://github.com/SigmaHQ/sigma/blob/master/rules/network/dns/net_dns_mal_cobaltstrike.yml) | SigmaHQ/sigma | The same prefixes in resolver or network DNS logs |
| [DNS TXT Answer with Possible Execution Strings](https://github.com/SigmaHQ/sigma/blob/master/rules/network/dns/net_dns_susp_txt_exec_strings.yml) | SigmaHQ/sigma | `TXT` answers that carry `IEX`, `Invoke-Expression` or `cmd.exe`, the download-cradle side of DNS C2 |
| [Nslookup PowerShell Download Cradle - ProcessCreation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_nslookup_poweshell_download.yml) | SigmaHQ/sigma | PowerShell starting `nslookup` with a `TXT` query type to fetch a payload |
| [Suspicious DNS Z Flag Bit Set](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_dns_susp_zbit_flag.yml) | SigmaHQ/sigma | Zeek queries with the reserved `Z` header bit set, which normal clients leave at 0 |

## References

- [SigmaHQ: DNS Exfiltration and Tunneling Tools Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_dns_exfiltration_tools_execution.yml)
- [SigmaHQ: Suspicious DNS Query with B64 Encoded String](https://github.com/SigmaHQ/sigma/blob/master/rules/network/dns/net_dns_susp_b64_queries.yml)
- [Splunk: DNS Query Length With High Standard Deviation](https://github.com/splunk/security_content/blob/develop/detections/network/dns_query_length_with_high_standard_deviation.yml)
- [iodine: README, query types and encodings](https://github.com/yarrick/iodine/blob/master/README.md)
- [dnscat2: protocol documentation](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [Sigma correlation rules](https://sigmahq.io/docs/meta/correlations.html)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1071.004: DNS](https://attack.mitre.org/techniques/T1071/004/)
- [ATT&CK T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [Unit 42: Understanding DNS Tunneling Traffic in the Wild](https://unit42.paloaltonetworks.com/dns-tunneling-in-the-wild/)
- [Unit 42: Uncovering New Campaigns from Daily Tunneling Detection](https://unit42.paloaltonetworks.com/detecting-dns-tunneling-campaigns/)
