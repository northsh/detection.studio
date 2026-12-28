# Sysmon setup

> Choose a Sysmon configuration, roll it out, find what it excludes and check that its events reach your SIEM beside or instead of an endpoint sensor.

Source: https://detection.studio/docs/sources/windows-endpoint

Sysmon adds to Security 4688 the file hashes, the parent command line and `OriginalFileName`, and its other event IDs cover network connections, registry changes and named pipes. No SIEM agent installs it for you, and it writes only what its configuration asks for. A correct rule stays quiet when one line of XML excludes the event it reads. Check the configuration before you tune the rule.

> [!TIP] Do this first
> 1. Start from a public configuration, and run it on a pilot group for a week.
> 2. Check that the [categories your rules read](#categories-a-configuration-turns-off) are on in it.
> 3. Keep the file in Git, with a reviewer and a reason for each exclusion.
> 4. Raise the Sysmon channel [above its default size](https://detection.studio/docs/sources/windows#log-size-and-overwriting).
> 5. Alert on events 4, 16 and 255, below.

## Choosing a configuration

| Configuration | Description |
| --- | --- |
| [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) | The original template. Almost every line is commented, so you can learn Sysmon from it |
| [Neo23x0/sysmon-config](https://github.com/Neo23x0/sysmon-config) | Florian Roth's fork. It merged the open pull requests of the original and adds coverage such as Cobalt Strike named pipes |
| [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) | One module per technique, merged into a config. Easier to review and maintain |

The best start is Florian Roth's fork. After the pilot week, add exclusions for the programs that week shows to be noisy, which are usually the backup agent, the deployment tooling and the endpoint detection and response (EDR) sensor you already run on the same hosts.

```powershell [Install, update and read back]
sysmon.exe -accepteula -i sysmonconfig-export.xml   # first install
sysmon.exe -c sysmonconfig-export.xml               # push a new configuration
sysmon.exe -c                                       # print the configuration in use
```

Pass a file. Without one, Sysmon hashes images with SHA1 and leaves network monitoring off. A host that missed a rollout keeps its old configuration and reports nothing about it. You can find those hosts by running the last command on a sample after each push.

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
> - Prefer dropping noise in a [filter](https://detection.studio/docs/filtering) when you can afford the volume, because the event stays searchable.
> - Give a model the configuration and a sample of your noisiest events, and review each exclusion it proposes.

## Checking that it still logs

| Event | Written when | Meaning on a host you didn't touch |
| --- | --- | --- |
| 4 | The Sysmon service starts or stops | Possibly someone [stopping the sensor](https://detection.studio/docs/deeper/silent-hosts) |
| 16 | The configuration changes | A new file that didn't come from your deployment tool |
| 255 | Sysmon hits an error | Heavy load or a failed task, so events may be missing |

These events catch a change. For a host that Sysmon didn't reach, compare the hosts sending Security events with those sending Sysmon events.

```spl [Hand-written: hosts without Sysmon]
index=windows (source="*WinEventLog:Security" OR source="*WinEventLog:Microsoft-Windows-Sysmon/Operational") earliest=-24h
| stats count(eval(like(source, "%Sysmon%"))) AS sysmon BY host
| where sysmon = 0
```

> [!WARNING] The agent needs the channel too
> Sysmon writes to `Microsoft-Windows-Sysmon/Operational`, which your agent collects once you name it. A [Splunk forwarder](https://detection.studio/docs/sources/windows#splunk-universal-forwarder) running as a virtual account may also be refused access to it, and on Splunk the search head needs the Sysmon add-on to extract fields.

## Sysmon beside an EDR sensor

EDR sensors record many of the same activities, choose what to sample themselves and store it in the vendor's cloud. Sysmon gives you the raw event and a filter you control, at the price of maintaining it.

| Situation | Choice |
| --- | --- |
| An EDR with raw telemetry you can export | Export it, and run Sysmon on domain controllers and servers that matter most |
| An EDR that sends alerts alone | Run Sysmon on each host your own rules cover |
| No EDR | Sysmon, plus 4688 with command lines as a second source |

Keep 4688 on. It comes from Windows itself, so process creation is still recorded after someone unloads Sysmon. Rules written for Sigma's categories convert to either source, and [Field mapping](https://detection.studio/docs/data-quality/field-mapping) shows where the fields differ.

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
