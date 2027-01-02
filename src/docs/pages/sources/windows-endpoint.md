---
icon: windows
title: Sysmon setup
description: Choose a Sysmon configuration, roll it out, find what it excludes and check that its events reach your SIEM beside or instead of an endpoint sensor.
---

If a Sysmon rule stays quiet, check the host before tuning the rule. You'll need to install Sysmon separately from your SIEM agent, and one line in its XML configuration can exclude the event your rule reads.

Compared with Security 4688, Sysmon gives you file hashes, the parent's command line and `OriginalFileName`. Other Sysmon event IDs cover network connections, registry changes and named pipes.

## Choosing a configuration

| Configuration | Description |
| --- | --- |
| [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) | The original template. Almost every line is commented, so you can learn Sysmon from it |
| [Neo23x0/sysmon-config](https://github.com/Neo23x0/sysmon-config) | Florian Roth's fork. It merged the open pull requests of the original and adds coverage such as Cobalt Strike named pipes |
| [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) | One module per technique, merged into a config. Easier to review and maintain |

Start with Florian Roth's fork. Before you exclude a program that generates a lot of events during the pilot week, look at a few of those events to see what you'd lose if you stopped collecting them. You'll often find the backup agent, deployment tools and the endpoint detection and response (EDR) sensor among the busiest programs.

```powershell [Install, update and read back]
sysmon.exe -accepteula -i sysmonconfig-export.xml   # first install
sysmon.exe -c sysmonconfig-export.xml               # push a new configuration
sysmon.exe -c                                       # print the configuration in use
```

Supply the configuration file when you install Sysmon. Otherwise it hashes images with SHA1 and leaves network monitoring off.

Once you've rolled out the first version, it's easy to miss a host that didn't get the next update because it can carry on sending events under its old configuration. After each push, use the last command on a sample of hosts to see what they loaded.

Keep the file in Git, with a reviewer and a reason for each exclusion. Raise the Sysmon channel [above its default size](/docs/sources/windows#log-size-and-overwriting) in the same rollout.

<Cards>
<Card href="/docs/labs/sysmon">Six configurations compared by volume and by attack tests matched.</Card>
</Cards>

## Categories a configuration turns off

Compare the logs your rules read with the configuration before you count a rule as coverage.

| Sigma category | Sysmon event | Check in the configuration |
| --- | --- | --- |
| `process_creation` | 1 | Exclusions by path that an attacker can write to |
| `network_connection` | 3 | Off by default. Includes for `bitsadmin.exe` find nothing, as it opens no connections itself |
| `driver_load` | 6 | Excluding signers such as `microsoft` also hides drivers that Microsoft only attested |
| `image_load` | 7 | Off by default, and an empty include in SwiftOnSecurity's file |
| `process_access` | 10 | An empty include in SwiftOnSecurity's file, so rules on LSASS access read nothing |
| `file_event` | 11 | Only the listed paths and extensions |
| `registry_set` | 13 | Only the listed keys |
| `pipe_created` | 17 and 18 | Often a list of known tool names, which a renamed pipe avoids |
| `wmi_event` | 19 to 21 | Logged without exclusions in SwiftOnSecurity's file |
| `dns_query` | 22 | Large exclusion lists for advertising and cloud domains |
| `file_rename` | None | Sysmon has no rename event, so use an EDR sensor |

> [!TIP] Writing exclusions that hold up
> - An exclude rule overrides an include rule, so one broad exclusion beats a dozen careful includes.
> - Match the full path plus the signer or parent. A bare process name lets an attacker hide by renaming a file.
> - Skip folders that users can write to, such as `C:\ProgramData` or `C:\Users`.
> - Look for an empty include such as `<ProcessAccess onmatch="include"/>`. It logs nothing.
> - Prefer dropping noise in a [filter](/docs/filtering) when you can afford the volume, because the event stays searchable.
> - Give a model the configuration and a sample of your noisiest events, and review each exclusion it proposes.

## Checking that it still logs

| Event | Written when | Meaning on a host you didn't touch |
| --- | --- | --- |
| 4 | The Sysmon service starts or stops | Possibly someone [stopping the sensor](/docs/deeper/silent-hosts) |
| 16 | The configuration changes | A new file that didn't come from your deployment tool |
| 255 | Sysmon hits an error | Heavy load or a failed task, so events may be missing |

A change event can help you investigate a machine that was already reporting. What about a new laptop that missed the Sysmon rollout altogether?

Start with the machines sending Windows Security events and check which of them also send Sysmon events. If you find a gap, check whether Sysmon is installed on the host and whether the agent is collecting its output.

```spl [Hand-written: hosts without Sysmon]
index=windows (source="*WinEventLog:Security" OR source="*WinEventLog:Microsoft-Windows-Sysmon/Operational") earliest=-24h
| stats count(eval(like(source, "%Sysmon%"))) AS sysmon BY host
| where sysmon = 0
```

> [!WARNING] The agent needs the channel too
> Sysmon writes to `Microsoft-Windows-Sysmon/Operational`, which your agent collects once you name it. A [Splunk forwarder](/docs/sources/windows#splunk-universal-forwarder) running as a virtual account may also be refused access to it, and on Splunk the search head needs the Sysmon add-on to extract fields.

## Sysmon beside an EDR sensor

EDR sensors record many of the same activities, choose what to sample themselves and store it in the vendor's cloud. Sysmon gives you the raw event and a filter you control, at the price of maintaining it.

| Situation | Choice |
| --- | --- |
| An EDR with raw telemetry you can export | Export it, and run Sysmon on domain controllers and servers that matter most |
| An EDR that sends alerts alone | Run Sysmon on each host your own rules cover |
| No EDR | Sysmon, plus 4688 with command lines as a second source |

Keep 4688 enabled alongside Sysmon. Windows can still record process creation there if someone unloads Sysmon. Sigma's categories let you convert rules for either source. Before you rely on 4688 to cover the gap, work through [Field mapping](/docs/data-quality/field-mapping) to see which of your rules depend on details such as the parent's command line that 4688 doesn't supply.

## Guides to follow

- The [TrustedSec Sysmon Community Guide](https://github.com/trustedsec/SysmonCommunityGuide) has a chapter for each event type and one on configuration.
- Microsoft's [Sysmon page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) lists each event and field, with the filter syntax.

## References

- [Microsoft: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [TrustedSec: Sysmon Community Guide](https://github.com/trustedsec/SysmonCommunityGuide)
- [SwiftOnSecurity: sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config/blob/master/sysmonconfig-export.xml)
- [Neo23x0: sysmon-config](https://github.com/Neo23x0/sysmon-config)
- [Olaf Hartong: sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [Microsoft: Attestation signing for drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation)
