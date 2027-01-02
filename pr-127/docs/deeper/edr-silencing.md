# EDR silencing with WFP

> Catch an attacker who leaves the EDR sensor running and blocks its outbound traffic with Windows Filtering Platform filters.

Source: https://detection.studio/docs/deeper/edr-silencing

> [!TIP] Page summary
> - Turn on success auditing for Other Policy Change Events, which writes 5447 when a filter is added, and for Filtering Platform Policy Change, which writes 5441 for each persistent filter at boot. Microsoft advises against the first because Group Policy updates log many 5447 events, so test its volume.
> - Alert on any 5447 that adds a block filter on the ALE Connect layers with an application ID condition. Allow your own agents by `ProviderKey` in a [filter file](https://detection.studio/docs/filtering).
> - Run the [silent hosts](https://detection.studio/docs/deeper/silent-hosts) check against your endpoint detection and response (EDR) console as well as your SIEM, as a silenced sensor stops reporting while the host stays online.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 5447](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5447) | A Windows Filtering Platform filter is added or changed, by Windows Firewall or any other program | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Other Policy Change Events" for success |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy). 4688 has no `OriginalFileName`. |

## Blocking the sensor's traffic

An endpoint can still block a known hash locally even after alerts and hunting data stop reaching your console. If the sensor is running, check whether it can connect.

[EDRSilencer](https://github.com/netero1010/EDRSilencer) leaves the EDR agent running and blocks its outbound traffic, which is quieter than killing it. Tamper protection blocks the obvious attempts to kill an agent, and the service stop raises an alert of its own. EDRSilencer walks the process list for about 50 hardcoded agent binaries, from `MsSense.exe` to `SentinelAgent.exe`. For each one it finds, it adds a Windows Filtering Platform (WFP) filter that blocks the binary's outbound connections on IPv4 and IPv6.

EDRSilencer hardcodes its filter's name, layers and provider, so the stock tool leaves the same values in your logs on each host. Each filter is called `Custom Outbound Filter` and goes on the ALE Connect v4 and v6 layers with the maximum weight. It carries the `FWPM_FILTER_FLAG_PERSISTENT` flag, so it survives a reboot, and belongs to a provider named `Microsoft Corporation` with the description `Microsoft Windows WFP Built-in custom provider.`

To compare the values in your logs with the filters still on the host, run `netsh wfp show filters`. It writes the full list to `filters.xml`.

<Screenshot src="https://detection.studio/images/docs/edr-silencing/wfp-filters.png" alt="A PowerShell terminal running netsh wfp show filters, then an excerpt of filters.xml showing a persistent block filter named Custom Outbound Filter on the ALE connect v4 layer with an application ID condition on msmpeng.exe" caption="The stock name (1), the persistent flag (2), the application ID condition on the sensor's path (3) and the block action (4) are the values event 5447 reports as FilterName, the ALE Connect v4 layer, the d78e1e87 condition GUID and %%16389." />

Threat actors have tried to fold EDRSilencer into their intrusions, according to telemetry Trend Micro reported in October 2024. Adding missing agent binaries to the list made the EDR it tested stop sending logs. Most of the evidence below depends on an audit setting.

| Evidence | Where | Audit setting |
| --- | --- | --- |
| Filter added | Security 5447, `ChangeType` `%%16384` | Success for Other Policy Change Events |
| Persistent filter present at boot | Security 5441 | Success for Filtering Platform Policy Change |
| Agent connection dropped | Security 5157, `Application` set to the agent | Failure for Filtering Platform Connection |
| Tool started | Process creation, `blockedr` on the command line | Sysmon 1 or 4688 with command lines |
| Silence | The EDR console and the SIEM | None |

## Common rule failures

SigmaHQ's [EDRSilencer filter rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_hktl_edr_silencer.yml) matches the hardcoded filter name and is the first rule most teams deploy. The version below adds a second selection that looks for agent binaries in the filter's condition. The events come from the 5447 that Splunk's attack range recorded for EDRSilencer, with the host renamed, plus two forks that renamed the filter.

```sigma live exercise focus="6-15"
title: EDRSilencer filter added
logsource:
  product: windows
  service: security
detection:
  selection_event:
    EventID: 5447
  selection_name:
    FilterName|contains: 'Custom Outbound Filter'
  selection_agent:
    Conditions|contains:
      - 'MsMpEng.exe'
      - 'MsSense.exe'
      - 'SentinelAgent.exe'
  condition: selection_event and (selection_name or selection_agent)
level: high
```
```json events
[
  {"_expect": true, "_note": "Stock EDRSilencer blocks MsMpEng.exe", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "16824", "UserName": "CONTOSO\\adm_jdoe", "ProviderKey": "{a4b43ab7-75d5-4d88-a62c-8b5d2677c73d}", "ProviderName": "Microsoft Corporation", "FilterName": "Custom Outbound Filter", "FilterId": "305460", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 64 00 p.r.o.g.r.a.m.d. 00000040 61 00 74 00 61 00 5c 00-6d 00 69 00 63 00 72 00 a.t.a.\\.m.i.c.r. 00000050 6f 00 73 00 6f 00 66 00-74 00 5c 00 77 00 69 00 o.s.o.f.t.\\.w.i. 00000060 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000070 66 00 65 00 6e 00 64 00-65 00 72 00 5c 00 70 00 f.e.n.d.e.r.\\.p. 00000080 6c 00 61 00 74 00 66 00-6f 00 72 00 6d 00 5c 00 l.a.t.f.o.r.m.\\. 00000090 34 00 2e 00 31 00 38 00-2e 00 32 00 36 00 30 00 4...1.8...2.6.0. 000000a0 34 00 30 00 2e 00 37 00-2d 00 30 00 5c 00 6d 00 4.0...7.-.0.\\.m. 000000b0 73 00 6d 00 70 00 65 00-6e 00 67 00 2e 00 65 00 s.m.p.e.n.g...e. 000000c0 78 00 65 00 00 00 x.e..."},
  {"_expect": true, "_note": "A fork renamed the filter and blocks MsSense.exe, and the name match misses it", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305512", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 77 00 69 00 f.i.l.e.s.\\.w.i. 00000050 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000060 66 00 65 00 6e 00 64 00-65 00 72 00 20 00 61 00 f.e.n.d.e.r. .a. 00000070 64 00 76 00 61 00 6e 00-63 00 65 00 64 00 20 00 d.v.a.n.c.e.d. . 00000080 74 00 68 00 72 00 65 00-61 00 74 00 20 00 70 00 t.h.r.e.a.t. .p. 00000090 72 00 6f 00 74 00 65 00-63 00 74 00 69 00 6f 00 r.o.t.e.c.t.i.o. 000000a0 6e 00 5c 00 6d 00 73 00-73 00 65 00 6e 00 73 00 n.\\.m.s.s.e.n.s. 000000b0 65 00 2e 00 65 00 78 00-65 00 00 00 e...e.x.e..."},
  {"_expect": true, "_note": "A fork blocks SentinelAgent.exe on the IPv6 layer, and the name match misses it", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v6 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305513", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 73 00 65 00 f.i.l.e.s.\\.s.e. 00000050 6e 00 74 00 69 00 6e 00-65 00 6c 00 6f 00 6e 00 n.t.i.n.e.l.o.n. 00000060 65 00 5c 00 73 00 65 00-6e 00 74 00 69 00 6e 00 e.\\.s.e.n.t.i.n. 00000070 65 00 6c 00 20 00 61 00-67 00 65 00 6e 00 74 00 e.l. .a.g.e.n.t. 00000080 5c 00 73 00 65 00 6e 00-74 00 69 00 6e 00 65 00 \\.s.e.n.t.i.n.e. 00000090 6c 00 61 00 67 00 65 00-6e 00 74 00 2e 00 65 00 l.a.g.e.n.t...e. 000000a0 78 00 65 00 00 00 x.e..."},
  {"_expect": false, "_note": "The Contoso VPN client blocks its own updater while the tunnel is down", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "3304", "UserName": "NT AUTHORITY\\SYSTEM", "ProviderKey": "{0b7e2c4a-9f13-4d8e-b6a5-3c2d1e0f9a87}", "ProviderName": "Contoso VPN", "FilterName": "Contoso VPN split tunnel", "FilterId": "88120", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 76 00 70 00 n.t.o.s.o.\\.v.p. 00000060 6e 00 5c 00 63 00 6f 00-6e 00 74 00 6f 00 73 00 n.\\.c.o.n.t.o.s. 00000070 6f 00 76 00 70 00 6e 00-2e 00 65 00 78 00 65 00 o.v.p.n...e.x.e. 00000080 00 00 .."},
  {"_expect": false, "_note": "The Contoso backup agent adds a permit filter for itself (SIEM shows the rendered action)", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "Add", "Action": "Permit", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "2280", "UserName": "NT AUTHORITY\\SYSTEM", "ProviderKey": "{5d2a8c61-7e04-4b9f-a1c3-62f0e8d4b915}", "ProviderName": "Contoso Backup", "FilterName": "Contoso Backup Agent", "FilterId": "70214", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 62 00 61 00 n.t.o.s.o.\\.b.a. 00000060 63 00 6b 00 75 00 70 00-5c 00 62 00 61 00 63 00 c.k.u.p.\\.b.a.c. 00000070 6b 00 75 00 70 00 61 00-67 00 65 00 6e 00 74 00 k.u.p.a.g.e.n.t. 00000080 2e 00 65 00 78 00 65 00-00 00 ..e.x.e..."}
]
```

The stock tool alerts, and both forks get through. Before reading on, try to catch the renamed filters without adding another name to the list.

A fork beats the name match by changing one string constant in EDRSilencer's source, and the agent selection can't match at all. `Conditions` holds the application ID as a hex dump of a UTF-16 device path, so `msmpeng.exe` shows up as `m.s.m.p.e.n.g...e.x.e` between byte columns, and longer paths wrap the name across dump lines. Splunk's [EDR process detection](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_filtering_platform_filter_added_to_block_edr_process.yml) strips the hex and the dots with `rex` before it matches, which a Sigma rule can't do.

## How to fix it

> [!SUCCESS]- Show the answer
> Match what the filter does instead of what it's called. EDRSilencer and its forks need an added filter (`%%16384`), a block action (`%%16389`), the ALE Connect layer and an application ID condition, whose GUID `d78e1e87-8644-4ea5-9437-d809ecefc971` appears in plain text at the start of `Conditions`. The rule also accepts the rendered strings `Add` and `Block`, which some collectors write in place of the message codes. Published samples show the v4 layer name, so check a v6 filter in your own 5447 events.

```sigma live focus="7-17"
title: Outbound block filter added for one application
id: 18305e5a-a841-4ec5-9983-e654f5999d10
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5447
    ChangeType:
      - '%%16384'
      - 'Add'
    Action:
      - '%%16389'
      - 'Block'
    LayerName|startswith: 'ALE Connect v'
    Conditions|contains: 'd78e1e87-8644-4ea5-9437-d809ecefc971'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Stock EDRSilencer blocks MsMpEng.exe", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "16824", "UserName": "CONTOSO\\adm_jdoe", "ProviderKey": "{a4b43ab7-75d5-4d88-a62c-8b5d2677c73d}", "ProviderName": "Microsoft Corporation", "FilterName": "Custom Outbound Filter", "FilterId": "305460", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 64 00 p.r.o.g.r.a.m.d. 00000040 61 00 74 00 61 00 5c 00-6d 00 69 00 63 00 72 00 a.t.a.\\.m.i.c.r. 00000050 6f 00 73 00 6f 00 66 00-74 00 5c 00 77 00 69 00 o.s.o.f.t.\\.w.i. 00000060 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000070 66 00 65 00 6e 00 64 00-65 00 72 00 5c 00 70 00 f.e.n.d.e.r.\\.p. 00000080 6c 00 61 00 74 00 66 00-6f 00 72 00 6d 00 5c 00 l.a.t.f.o.r.m.\\. 00000090 34 00 2e 00 31 00 38 00-2e 00 32 00 36 00 30 00 4...1.8...2.6.0. 000000a0 34 00 30 00 2e 00 37 00-2d 00 30 00 5c 00 6d 00 4.0...7.-.0.\\.m. 000000b0 73 00 6d 00 70 00 65 00-6e 00 67 00 2e 00 65 00 s.m.p.e.n.g...e. 000000c0 78 00 65 00 00 00 x.e..."},
  {"_expect": true, "_note": "A fork renamed the filter and blocks MsSense.exe", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305512", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 77 00 69 00 f.i.l.e.s.\\.w.i. 00000050 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000060 66 00 65 00 6e 00 64 00-65 00 72 00 20 00 61 00 f.e.n.d.e.r. .a. 00000070 64 00 76 00 61 00 6e 00-63 00 65 00 64 00 20 00 d.v.a.n.c.e.d. . 00000080 74 00 68 00 72 00 65 00-61 00 74 00 20 00 70 00 t.h.r.e.a.t. .p. 00000090 72 00 6f 00 74 00 65 00-63 00 74 00 69 00 6f 00 r.o.t.e.c.t.i.o. 000000a0 6e 00 5c 00 6d 00 73 00-73 00 65 00 6e 00 73 00 n.\\.m.s.s.e.n.s. 000000b0 65 00 2e 00 65 00 78 00-65 00 00 00 e...e.x.e..."},
  {"_expect": true, "_note": "A fork blocks SentinelAgent.exe on the IPv6 layer", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v6 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305513", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 73 00 65 00 f.i.l.e.s.\\.s.e. 00000050 6e 00 74 00 69 00 6e 00-65 00 6c 00 6f 00 6e 00 n.t.i.n.e.l.o.n. 00000060 65 00 5c 00 73 00 65 00-6e 00 74 00 69 00 6e 00 e.\\.s.e.n.t.i.n. 00000070 65 00 6c 00 20 00 61 00-67 00 65 00 6e 00 74 00 e.l. .a.g.e.n.t. 00000080 5c 00 73 00 65 00 6e 00-74 00 69 00 6e 00 65 00 \\.s.e.n.t.i.n.e. 00000090 6c 00 61 00 67 00 65 00-6e 00 74 00 2e 00 65 00 l.a.g.e.n.t...e. 000000a0 78 00 65 00 00 00 x.e..."},
  {"_expect": false, "_note": "The Contoso VPN client blocks its own updater while the tunnel is down, excluded by the filter file", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "3304", "UserName": "NT AUTHORITY\\SYSTEM", "ProviderKey": "{0b7e2c4a-9f13-4d8e-b6a5-3c2d1e0f9a87}", "ProviderName": "Contoso VPN", "FilterName": "Contoso VPN split tunnel", "FilterId": "88120", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 76 00 70 00 n.t.o.s.o.\\.v.p. 00000060 6e 00 5c 00 63 00 6f 00-6e 00 74 00 6f 00 73 00 n.\\.c.o.n.t.o.s. 00000070 6f 00 76 00 70 00 6e 00-2e 00 65 00 78 00 65 00 o.v.p.n...e.x.e. 00000080 00 00 .."},
  {"_expect": false, "_note": "The Contoso backup agent adds a permit filter for itself (SIEM shows the rendered action)", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "Add", "Action": "Permit", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "2280", "UserName": "NT AUTHORITY\\SYSTEM", "ProviderKey": "{5d2a8c61-7e04-4b9f-a1c3-62f0e8d4b915}", "ProviderName": "Contoso Backup", "FilterName": "Contoso Backup Agent", "FilterId": "70214", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\.d.e.v.i.c.e.\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 62 00 61 00 n.t.o.s.o.\\.b.a. 00000060 63 00 6b 00 75 00 70 00-5c 00 62 00 61 00 63 00 c.k.u.p.\\.b.a.c. 00000070 6b 00 75 00 70 00 61 00-67 00 65 00 6e 00 74 00 k.u.p.a.g.e.n.t. 00000080 2e 00 65 00 78 00 65 00-00 00 ..e.x.e..."}
]
```
```yaml filter focus="6-10"
title: Approved WFP providers
logsource:
  product: windows
  service: security
filter:
  rules:
    - 18305e5a-a841-4ec5-9983-e654f5999d10 # Outbound block filter added for one application
  selection:
    ProviderKey: '{0b7e2c4a-9f13-4d8e-b6a5-3c2d1e0f9a87}' # Contoso VPN client
  condition: not selection
```

Expect some legitimate hits from VPN clients, DLP agents and Windows Firewall outbound block rules for a program, which add filters of the same shape. Run the rule over a week of 5447 events, then allow each provider by `ProviderKey`. EDRSilencer leaves the provider key blank, so Windows generates a new one. The key isn't a secret, though. A fork with administrator rights can attach its filter to an approved provider's key, so review which programs the approved providers block.

## Command lines and blocked connections

The process rule below catches EDRSilencer after a rename, as the verbs come from its argument parser. It's a backstop for hosts whose Security log you don't collect.

```sigma live focus="6-13"
title: EDRSilencer command line
logsource:
  product: windows
  category: process_creation
detection:
  selection_image:
    - Image|endswith: '\EDRSilencer.exe'
    - OriginalFileName: 'EDRSilencer.exe'
  selection_verbs:
    CommandLine|endswith:
      - ' blockedr'
      - ' unblockall'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "The renamed tool blocks every agent it finds", "Image": "C:\\Users\\Public\\svchelper.exe", "OriginalFileName": "", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "C:\\Users\\Public\\svchelper.exe blockedr"},
  {"_expect": true, "_note": "The stock binary blocks one path", "Image": "C:\\Temp\\EDRSilencer.exe", "OriginalFileName": "EDRSilencer.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "EDRSilencer.exe block \"C:\\Program Files\\Windows Defender Advanced Threat Protection\\MsSense.exe\""},
  {"_expect": false, "_note": "An administrator dumps the WFP filters to filters.xml", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "netsh wfp show filters"}
]
```

SigmaHQ's 5157 rule fires when WFP drops an EDR agent's connection, whichever tool added the filter. It lists about 70 agent binaries in `Application`. You need failure auditing on Filtering Platform Connection, which logs every dropped inbound connection as well. Check the volume on a few servers before you roll it out to the whole fleet.

## Hunting tips

- A 5447 carries `ProcessId` and `UserName` but no image path. Join the process ID to Sysmon 1 or 4688 on the same host within a minute to find the binary, whatever it was renamed to.
- A filter planted before you turned on 5447 auditing turns up in 5441 at the next boot. Splunk's detection notes that persistent filters are reloaded when the Base Filtering Engine starts, and 5441 shows them then.
- Search the `filters.xml` that `netsh wfp show filters` writes for your agent's binary name and for the provider description `Microsoft Windows WFP Built-in custom provider.`, which EDRSilencer registers.
- [EDRPrison](https://github.com/senzee1984/EDRPrison) loads the signed WinDivert callout driver and adds runtime filters, which leave no persistent filter for 5441 to show. SigmaHQ's WinDivert driver load rule covers the driver.
- Persistent filters live under `HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\Persistent\Filter`. SigmaHQ's experimental rule excludes `svchost.exe`, which is the Base Filtering Engine itself, so it only fires for a tool that writes those keys directly.
- A host that keeps sending Windows events while its EDR agent shows as offline fits this technique. A stopped or broken agent looks the same, so check the WFP filters before you decide.

## Prevention and testing

Remove local admin from daily accounts, as adding a WFP filter takes administrator rights. Use application control on servers, so an unsigned tool like this doesn't start.

EDRSilencer can block any program you name, so test it on `curl.exe` and leave the sensor alone. Compile it from source on a test machine. Your antivirus will probably remove it otherwise.

```powershell
.\EDRSilencer.exe block "C:\Windows\System32\curl.exe"
.\EDRSilencer.exe unblockall
```

The `block` command should set off both the 5447 rule and the command-line rule. If only the command-line rule alerts, check the audit settings for 5447.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [HackTool - EDRSilencer Execution - Filter Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_hktl_edr_silencer.yml) | SigmaHQ/sigma | 5441 and 5447 with the stock filter name, missed by renamed forks |
| [Windows Filtering Platform Blocked Connection From EDR Agent Binary](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/object_access/win_security_wfp_endpoint_agent_blocked.yml) | SigmaHQ/sigma | 5157 drops for about 70 agent binaries, whichever tool added the filter |
| [HackTool - EDRSilencer Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_edrsilencer.yml) | SigmaHQ/sigma | Image name, `OriginalFileName` or description of the stock binary |
| [Hacktool Execution - Imphash](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_execution_via_imphashes.yml) | SigmaHQ/sigma | Includes the EDRSilencer import hash, so it survives a rename but not a recompile |
| [WinDivert Driver Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_windivert.yml) | SigmaHQ/sigma | The callout driver EDRPrison loads |
| [WFP Filter Added via Registry](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_susp_wfp_filter_added.yml) | SigmaHQ/sigma | Experimental, direct writes to the BFE persistent filter keys |

## References

- [GitHub: netero1010/EDRSilencer](https://github.com/netero1010/EDRSilencer)
- [Trend Micro: EDRSilencer, disrupting endpoint security solutions](https://www.trendmicro.com/en_gb/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html)
- [Huntress: Silencing the EDR Silencers](https://www.huntress.com/blog/silencing-the-edr-silencers)
- [Splunk: Windows EDRSilencer Custom Outbound Filter Added](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_edrsilencer_custom_outbound_filter_added.yml)
- [Splunk: Windows Filtering Platform Filter Added To Block EDR Process](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_filtering_platform_filter_added_to_block_edr_process.yml)
- [GitHub: senzee1984/EDRPrison](https://github.com/senzee1984/EDRPrison)
- [MDSec: Nighthawk 0.2.6, three wise monkeys](https://www.mdsec.co.uk/2023/09/nighthawk-0-2-6-three-wise-monkeys/)
- [Microsoft: 5447 A Windows Filtering Platform filter has been changed](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5447)
- [Microsoft: WFP auditing and logging](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging)
- [ATT&CK T1685: Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/)
