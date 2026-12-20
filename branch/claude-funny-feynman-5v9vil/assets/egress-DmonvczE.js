var e=`---
icon: hunt
title: Network egress
description: Find system tools connecting to public addresses with the cidr modifier.
badges: ["cidr", "network_connection", "filters"]
attack: ["T1071"]
---

\`rundll32.exe\` connecting to a public address usually means a malicious DLL calling home ([T1218.011](https://attack.mitre.org/techniques/T1218/011/), [T1071](https://attack.mitre.org/techniques/T1071/)). \`regsvr32.exe\`, \`mshta.exe\` and \`certutil.exe\` call home the same way. Alerting is easy. Excluding private address space is where rules break, because ranges don't line up with text prefixes and each SIEM compares addresses differently. This page fixes a \`startswith\` exclusion with \`cidr\`, then excludes your own public servers with a filter an attacker can't satisfy.

## Private address space

| Range | Purpose | Text prefix that matches it |
| --- | --- | --- |
| \`10.0.0.0/8\` | Private ([RFC 1918](https://datatracker.ietf.org/doc/html/rfc1918)) | \`10.\` |
| \`172.16.0.0/12\` | Private (RFC 1918) | None: sixteen prefixes from \`172.16.\` to \`172.31.\` |
| \`192.168.0.0/16\` | Private (RFC 1918) | \`192.168.\` |
| \`127.0.0.0/8\` | Loopback | \`127.\` |
| \`169.254.0.0/16\` | Link-local | \`169.254.\` |
| \`::1/128\` | IPv6 loopback | \`::1\`, if every source writes it in that form |
| \`fe80::/10\` | IPv6 link-local | None: \`fe8\`, \`fe9\`, \`fea\` and \`feb\` |
| \`fc00::/7\` | IPv6 unique local ([RFC 4193](https://datatracker.ietf.org/doc/html/rfc4193)) | \`fc\` and \`fd\`, as long as addresses are stored in text form |

The test events use the [documentation ranges](https://datatracker.ietf.org/doc/html/rfc5737) \`192.0.2.0/24\`, \`198.51.100.0/24\`, \`203.0.113.0/24\` and \`2001:db8::/32\`, which a rule treats as public.

## The naive rule

This is a cut-down SigmaHQ [Rundll32 Internet Connection](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_rundll32_net_connections.yml). It reads [Sysmon](/docs/coverage/telemetry) event 3 (\`network_connection\`) and excludes private destinations with \`startswith\`.

\`\`\`sigma live exercise targets="splunk,esql,kusto@microsoft_xdr" focus="10-15"
title: Rundll32 connects to a public address
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    Initiated: 'true'
  filter_main_private:
    DestinationIp|startswith:
      - '10.'
      - '192.168.'
      - '172.16.'
      - '127.'
  condition: selection and not filter_main_private
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv4 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.50", "DestinationPort": 443},
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv6 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "2001:db8:4::20", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches an internal file server on 10.x over SMB", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "10.20.30.40", "DestinationPort": 445},
  {"_expect": false, "_note": "A rundll32 process reaches the internal web proxy on 172.20.x", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "172.20.1.15", "DestinationPort": 8080},
  {"_expect": false, "_note": "A rundll32 process queries the link-local cloud metadata address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "169.254.169.254", "DestinationPort": 80},
  {"_expect": false, "_note": "A rundll32 process reaches an internal SMB share on an IPv6 unique local address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "fd12:3456:789a::10", "DestinationPort": 445}
]
\`\`\`

Three of the six events behave as expected. The proxy at \`172.20.1.15\` is private but does not start with \`172.16.\`, and the link-local and IPv6 addresses are not covered at all. Before reading on, try to fix the filter. Replace \`startswith\` with \`cidr\` and write each range from the table in CIDR notation.

## The \`cidr\` modifier

The number after the slash is how many leading bits must match. A \`/8\` boundary falls between octets, so a text prefix can describe it. A \`/12\` boundary falls inside the second octet, so \`172.16.0.0/12\` (up to \`172.31.255.255\`) has no single prefix.

<CidrExplorer />

Switch between the ranges and move the prefix. The \`10\` prefix also matches \`100.64.1.1\`, and \`172.\` matches public addresses in \`172.64.0.0\`, so both string exclusions hide traffic you want the rule to see.

With \`cidr\`, the backend compares addresses numerically, and IPv6 uses the same syntax. The list below is the one SigmaHQ uses across its network rules, so your rules exclude the same space as the ones you import.

\`\`\`sigma live targets="splunk,esql,kusto@microsoft_xdr,eql,sqlite" focus="10-19"
title: Rundll32 connects to a public address
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    Initiated: 'true'
  filter_main_private:
    DestinationIp|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
      - '127.0.0.0/8'
      - '169.254.0.0/16'
      - '::1/128'
      - 'fe80::/10'
      - 'fc00::/7'
  condition: selection and not filter_main_private
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv4 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.50", "DestinationPort": 443},
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv6 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "2001:db8:4::20", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches an internal file server on 10.x over SMB", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "10.20.30.40", "DestinationPort": 445},
  {"_expect": false, "_note": "A rundll32 process reaches the internal web proxy on 172.20.x", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "172.20.1.15", "DestinationPort": 8080},
  {"_expect": false, "_note": "A rundll32 process queries the link-local cloud metadata address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "169.254.169.254", "DestinationPort": 80},
  {"_expect": false, "_note": "A rundll32 process reaches an internal SMB share on an IPv6 unique local address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "fd12:3456:789a::10", "DestinationPort": 445}
]
\`\`\`

The \`Initiated: 'true'\` condition matters as much as the ranges. Sysmon logs both directions, and without it the rule would also match inbound connections to a host where \`rundll32.exe\` happens to be listening.

> [!TIP] Pair it with a process rule
> A network rule only fires once the connection happens. SigmaHQ's [Rundll32 Execution Without CommandLine Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) catches an earlier step: \`rundll32.exe\` started with no DLL to load, which the rule's author tied to Cobalt Strike beacon activity.

## Range matching per backend

Switch the target in the example above to compare these.

| Backend | Converted form | Notes |
| --- | --- | --- |
| Splunk | \`DestinationIp="10.0.0.0/8"\` | IPv4 only in \`search\`. For IPv6, community reports point to \`cidrmatch()\` in \`where\` |
| ES\\|QL | \`cidr_match(DestinationIp, "10.0.0.0/8")\` | IPv4 and IPv6 on \`ip\` fields |
| EQL | \`cidrMatch(DestinationIp, "10.0.0.0/8")\` | As for ES\\|QL |
| Lucene | \`DestinationIp:10.0.0.0\\/8\` | A range on \`ip\` fields, a literal string on \`keyword\` |
| KQL | \`ipv4_is_in_range(RemoteIP, "10.0.0.0/8")\` | Also used for the IPv6 ranges, which needs \`ipv6_is_in_range\` |
| SQLite | \`DestinationIp LIKE '10.%'\` | Text prefixes: sixteen \`LIKE\` clauses for one \`/12\`, \`fe8_:%\` for IPv6 |

The \`microsoft_xdr\` [pipeline](/docs/data-quality/field-mapping) also drops the \`Initiated\` condition, so the KQL query matches inbound connections too. Read the converted query for every target you deploy to.

> [!TIP] Check the field type first
> ECS maps \`destination.ip\` as \`ip\`. A custom index that stores addresses as \`keyword\` turns every range into a string comparison that matches nothing. In an exclusion that's noisy, in an inclusion rule it's silent.

## Excluding your own public servers

Contoso's update servers live in \`198.51.100.0/24\`, and a Contoso agent checks them through \`rundll32.exe\`. The tempting exclusion is \`DestinationHostname|endswith: '.contoso.com'\`. Sysmon fills that field from a reverse DNS lookup, and whoever owns an IP range controls its reverse DNS, so an attacker can make their server resolve to \`update.contoso.com\`. Exclude Contoso's range by \`cidr\` instead. The last test event is a convincing host name on someone else's address.

> [!FIELD] Mandiant, 2020
> In the [SUNBURST intrusions](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor), the attackers set the hostnames of their own servers to match legitimate hostnames in each victim's environment, and mostly used addresses in the victim's own country. A name or a country tells you little about who owns a server.

\`\`\`sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="2"
title: Rundll32 connects to a public address
id: 7a2d4e60-3f1b-4c8d-9e5a-6b7c8d9e0f12
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    Initiated: 'true'
  filter_main_private:
    DestinationIp|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
      - '127.0.0.0/8'
      - '169.254.0.0/16'
      - '::1/128'
      - 'fe80::/10'
      - 'fc00::/7'
  condition: selection and not filter_main_private
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv4 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.50", "DestinationHostname": "", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches the Contoso update server by its known host name", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "198.51.100.25", "DestinationHostname": "update.contoso.com", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches the internal file server fs01 over SMB", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "10.20.30.40", "DestinationHostname": "fs01.corp.contoso.com", "DestinationPort": 445},
  {"_expect": true, "_note": "Malware claims the Contoso update host name but connects to an unknown IP", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.80", "DestinationHostname": "update.contoso.com", "DestinationPort": 443}
]
\`\`\`
\`\`\`yaml filter focus="8-9"
title: Contoso public servers
logsource:
  product: windows
  category: network_connection
filter:
  rules:
    - 7a2d4e60-3f1b-4c8d-9e5a-6b7c8d9e0f12 # Rundll32 connects to a public address
  selection:
    DestinationIp|cidr: '198.51.100.0/24'
  condition: not selection
\`\`\`

The update server is excluded by address, and the impostor still alerts. The same [filter](/docs/filtering) can list every network rule that needs Contoso's ranges, so a new range is one line in one file.

> [!WARNING] Cloud ranges are not your ranges
> SigmaHQ's version of this rule excludes a few large Microsoft ranges because they caused false positives. Excluding a cloud provider's range also excludes every attacker who rents a server from that provider. Prefer exclusions on the process and its command line for those cases, and keep \`cidr\` exclusions for address space your organisation controls.

Don't trust residential addresses either. A destination that is neither private nor yours deserves the alert.

> [!FIELD] Microsoft, 2023
> Microsoft reported that [Volt Typhoon](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) proxied all of its network traffic to targets through compromised small office and home office routers, to blend into normal network activity. Reputation and geolocation lists see an ordinary broadband customer, so a rule that only flags known-bad addresses stays quiet.

## Keeping the list in Sigma

Write the ranges once in Sigma, with a test event for each kind of address. A backend change that breaks one of them, like the IPv4-only Kusto function, then shows up as a failing test in [CI](/docs/detection-as-code/deployment) instead of months of missed alerts.

## Hunting tips

Overlay VPNs put a third kind of address on your endpoints. Tailscale hands out node addresses from the carrier-grade NAT block \`100.64.0.0/10\`, which its [source](https://github.com/tailscale/tailscale/blob/main/net/tsaddr/tsaddr.go) defines as \`CGNATRange\`. That block isn't in RFC 1918, so the rule treats it as public and fires on every \`rundll32.exe\` connection to a tailnet peer. If you run Tailscale, add \`100.64.0.0/10\` to the Contoso filter file rather than the rule, so the exclusion is visible as a fact about your network. If you don't, leave it out, as an operator's own tailnet on a compromised laptop looks the same.

The process that opens the connection is often a host for injected code rather than the program that loaded the payload. Microsoft found that [Raspberry Robin](https://www.microsoft.com/en-us/security/blog/2022/10/27/raspberry-robin-worm-part-of-larger-ecosystem-facilitating-pre-ransomware-activity/) injects into \`regsvr32.exe\`, \`rundll32.exe\` and \`dllhost.exe\` before it contacts command and control servers on Tor nodes, and that the [SolarWinds attackers](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/) ran TEARDROP through \`rundll32.exe\`, which was also their main process for talking to C2. Copy this page's rule for \`dllhost.exe\` and \`regsvr32.exe\` with the same \`cidr\` filter, and you cover the injection targets as well as the loaders.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Network Connection Initiated By Regsvr32.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_regsvr32_network_activity.yml) | SigmaHQ/sigma | Any outbound connection from \`regsvr32.exe\`, with no range exclusion at all |
| [Outbound Network Connection Initiated By Script Interpreter](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_wscript_cscript_outbound_connection.yml) | SigmaHQ/sigma | \`wscript.exe\` and \`cscript.exe\` to public addresses, with a Microsoft \`/11\` excluded |
| [Dllhost.EXE Initiated Network Connection To Non-Local IP Address](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/network_connection/net_connection_win_dllhost_non_local_ip.yml) | SigmaHQ/sigma | A threat hunting rule for the injection target named in the tips above |
| [RegAsm.EXE Initiating Network Connection To Public IP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_regasm_network_activity.yml) | SigmaHQ/sigma | The .NET assembly registration tool to public addresses |
| [Outbound Network Connection Initiated By Cmstp.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_cmstp_initiated_connection.yml) | SigmaHQ/sigma | \`cmstp.exe\` to public addresses, with the same private range list as this page |
| [Office Application Initiated Network Connection To Non-Local IP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_office_outbound_non_local_ip.yml) | SigmaHQ/sigma | Word, Excel and Outlook to public addresses, with a long list of Microsoft and Akamai ranges to review before you deploy it |
| [Linux LOLBin - Curl or Wget External Network Connection](https://github.com/dcrowder252/threat-hunting-detections/blob/main/linux/lolbins-curl-wget-python-netcat/linux_lolbin_curl_wget_external_connection.yml) | dcrowder252/threat-hunting-detections | Experimental. The same pattern on Linux, with IPv4 private ranges only, so IPv6 destinations all alert |

## References

- [Sigma specification: Modifiers](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md)
- [SigmaHQ: Rundll32 Internet Connection](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_rundll32_net_connections.yml)
- [SigmaHQ: Uncommon Network Connection Initiated By Certutil.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_certutil_initiated_connection.yml)
- [Sysmon event 3: Network connection](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-3-network-connection)
- [SigmaHQ: Rundll32 Execution Without CommandLine Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [Mandiant: SUNBURST and the SolarWinds supply chain](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
- [Microsoft: Volt Typhoon targets US critical infrastructure](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [RFC 1918: Private address space](https://datatracker.ietf.org/doc/html/rfc1918)
- [RFC 4193: IPv6 unique local addresses](https://datatracker.ietf.org/doc/html/rfc4193)
- [RFC 5737: IPv4 documentation ranges](https://datatracker.ietf.org/doc/html/rfc5737)
- [Splunk community: cidrmatch with IPv6](https://community.splunk.com/t5/Splunk-Search/How-to-use-the-cidrmatch-function-with-IPV6-IP-addresses/td-p/134337)
- [Microsoft: Raspberry Robin and pre-ransomware activity](https://www.microsoft.com/en-us/security/blog/2022/10/27/raspberry-robin-worm-part-of-larger-ecosystem-facilitating-pre-ransomware-activity/)
- [Microsoft: Solorigate second-stage activation, SUNBURST to TEARDROP](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/)
- [Tailscale: tsaddr.go, the CGNAT range](https://github.com/tailscale/tailscale/blob/main/net/tsaddr/tsaddr.go)
- [ATT&CK T1218.011: Rundll32](https://attack.mitre.org/techniques/T1218/011/)
`;export{e as default};
//# sourceMappingURL=egress-DmonvczE.js.map