# Linux and macOS logs

> The syscalls, daemon messages and sensor hooks behind Linux and macOS events, and the activity that leaves no event at all.

Source: https://detection.studio/docs/sources/linux-macos

You can see sshd logins and system messages on a fresh Linux server without being able to tell which programs ran after sign-in. To record process, file and network events, install a sensor or load auditd rules. On a Mac, look for an endpoint sensor built on Apple's Endpoint Security framework.

Check what makes the sensor write each event before you reuse a rule. Sysmon for Linux borrows event IDs from [Sysmon on Windows](https://detection.studio/docs/sources/windows-endpoint), yet the same ID can fire under different conditions. Where a name is misleading, the examples below follow the sensor's source code.

## Linux process creation

| Property | Detail |
| --- | --- |
| Written when | A process calls `execve` or `execveat` successfully and starts running another program |
| Not written when | A shell runs a builtin such as `echo` or `cd`, opens a redirection, or forks without starting a program |
| Setting | Sysmon for Linux with a `ProcessCreate` rule, an endpoint detection and response (EDR) sensor, or an auditd rule such as `-a always,exit -F arch=b64 -S execve -S execveat -k process_creation` |
| Volume | High. A pipeline of four tools writes four events |

A [`/dev/tcp` redirection](https://detection.studio/docs/deeper/reverse-shells) or an `echo` typed at a prompt runs inside the shell, so the last event is the shell's own start. `CommandLine` shows the text only when another program passed it to `bash -c`. `Image` in Sysmon for Linux is the file the kernel loaded. A script started by its `#!` line appears as its interpreter, with the script's path in `CommandLine`.

A rule on `ParentImage` needs more than auditd. Its records carry a parent process ID with no parent path or command line. Use a sensor or collector that looks the parent up.

<details>
<summary>15 technique pages with rules that read it</summary>

[Agent output banners](https://detection.studio/docs/deeper/agent-banners), [Base64 offsets](https://detection.studio/docs/deeper/encoded), [Container escapes](https://detection.studio/docs/deeper/container-escape), [ESXi ransomware](https://detection.studio/docs/advanced/esxi-ransomware), [Fake system processes](https://detection.studio/docs/deeper/masquerading), [Instance metadata credentials](https://detection.studio/docs/deeper/metadata-credentials), [LD_PRELOAD rootkits](https://detection.studio/docs/deeper/ld-preload), [Log tampering](https://detection.studio/docs/deeper/log-tampering), [LOLBin downloads](https://detection.studio/docs/deeper/lolbin-downloads), [Machine-speed sessions](https://detection.studio/docs/deeper/machine-speed), [Reverse shells](https://detection.studio/docs/deeper/reverse-shells), [Silent hosts](https://detection.studio/docs/deeper/silent-hosts), [Suspicious process lineage](https://detection.studio/docs/deeper/lineage), [Defender tampering](https://detection.studio/docs/deeper/defender-tampering), [Package install scripts](https://detection.studio/docs/deeper/install-scripts).

</details>

## auditd records

| Property | Detail |
| --- | --- |
| Written when | A syscall matches a loaded audit rule, or the kernel, systemd, sshd or auditd reports an event of its own |
| Not written when | No rule covers the syscall or path, or a `never,task` rule switches syscall auditing off |
| Setting | Rules in `/etc/audit/rules.d/`, loaded with `augenrules --load`. `USER_LOGIN`, `SERVICE_STOP`, `CONFIG_CHANGE` and `DAEMON_END` need no rule while auditing is enabled |

A selection across two auditd record types matches nothing until your collector merges them. One syscall writes several records that share an event ID. `SYSCALL` holds `exe`, `auid` and the rule's `key`, `PATH` a file name, `EXECVE` the arguments as `a0` and `a1`, and `PROCTITLE` the command line cut at 128 bytes.

`auid` is the account that logged in. PAM sets it for sshd and cron sessions, `sudo` leaves it alone, and daemons show `4294967295`, meaning unset. A `-p wa` watch counts a file opened for writing even if nothing is written. Many systems ship the `never,task` rule, so check `auditctl -l` on a quiet host.

- [auditd for daily use](https://detection.studio/docs/labs/auditd): A tested set of rules to load, and the attacks it still can't see.

Rules that read it: [LD_PRELOAD rootkits](https://detection.studio/docs/deeper/ld-preload), [Log tampering](https://detection.studio/docs/deeper/log-tampering), [Secrets sweeps](https://detection.studio/docs/deeper/secrets-sweeps), [Silent hosts](https://detection.studio/docs/deeper/silent-hosts), [SSH authorized keys](https://detection.studio/docs/deeper/ssh-keys), [Time tampering](https://detection.studio/docs/deeper/time-tampering).

## Linux file creation

| Property | Detail |
| --- | --- |
| Written when | A program creates a new regular file through `open`, `openat` or `creat` |
| Not written when | A program opens an existing file to append or truncate it, or renames a finished file into place |
| Setting | Sysmon for Linux event 11, with a `FileCreate` rule in its configuration |

Sysmon for Linux writes event 11 for new files only. Windows also covers overwritten ones. It reports an `open` only if the file's access, change and modify times are identical and under 100 milliseconds old. Adding a line to an existing [`authorized_keys`](https://detection.studio/docs/deeper/ssh-keys) or `/etc/chrony.conf` writes nothing. `sed -i` writes one event that names its temporary file, such as `/etc/sedh9TZt9`, because Sysmon has no hook on `rename`.

Put an auditd `-p wa` watch on files that already exist. A `TargetFilename` that starts with `+` lost its leading folders to a kernel limit, so `startswith` misses it.

Rules that read it: [Cron and systemd timers](https://detection.studio/docs/deeper/cron-persistence), [NTP hijacking and time providers](https://detection.studio/docs/deeper/ntp-hijacking), [SSH authorized keys](https://detection.studio/docs/deeper/ssh-keys).

## Linux network connections

| Property | Detail |
| --- | --- |
| Written when | A TCP connection completes in either direction, or a process's UDP traffic is seen for the first time in 30 minutes |
| Not written when | A TCP connection is refused or times out, or more data crosses a connection that is already open |
| Setting | Sysmon for Linux event 3, with a `NetworkConnect` rule in its configuration. The event is optional |

`Image` in event 3 is the program that opened the socket. That is `bash` for a `/dev/tcp` shell and `python3` for a script that hands its socket to `/bin/sh` afterwards. Sysmon notes the process that sends the first TCP packet and writes the event once the handshake finishes, so a scan of closed ports leaves no event 3.

Select `Initiated` as `true` in a rule about outbound traffic. It is `false` for connections the host accepted. UDP events don't add up to a packet or query count, because repeats to the same address stay hidden for half an hour.

Rules that read it: [Reverse shells](https://detection.studio/docs/deeper/reverse-shells).

## Aurora Linux

| Property | Detail |
| --- | --- |
| Written when | An event on the host matches a loaded Sigma rule or an indicator. Aurora evaluates rules on the server itself and writes alerts |
| Not written when | The event matches none of the loaded rules, or the rule is below `--min-level`, which defaults to `medium` |
| Setting | The [aurora-linux](https://github.com/Nextron-Labs/aurora-linux) service, run as root on kernel 5.8 or later with `/sys/kernel/btf/vmlinux` present |
| Written to | `/var/log/aurora-linux/aurora.log` as JSON lines, or a TCP or UDP target |

Nextron's open-source agent for Linux suits a server that sends nothing to a SIEM. Aurora keeps its alerts and drops the other events, so you'll need a separate process log for an investigation.

It captures process starts, new and overwritten files, and TCP connections with eBPF. It also builds auditd-style records, so SigmaHQ's `linux/auditd` rules run with no auditd installed. Release 0.4.0 ships 244 SigmaHQ rules, and a default install loads 172 of them.

| Rules | Why they stay quiet | Fix |
| --- | --- | --- |
| 61 low and informational rules | Skipped by `--min-level` | `--min-level info` on hosts where you can take the noise |
| 11 rules on sshd, cron and other daemons | Syslog input is off | `--syslog-journal`, or `--syslog-log /var/log/auth.log` |
| 3 network rules on `DestinationHostname` | The name comes from DNS answers over UDP. Aurora misses DNS over TLS or HTTPS, and containers with their own network | Match the address too |
| Your rules with `windash`, or with a correlation | The engine refuses the modifier, and files that hold more than one rule | List both dashes, and count in your SIEM or [RSigma](https://detection.studio/docs/rsigma) |

Run `aurora --rules <folder> --dry-run` on your own rules in CI. It needs no root. The output names each rule it can't load and the command exits with an error, and `--strict-rules` extends that to rules that load but can't match, such as one that reads `Hashes`.

Other eBPF tools can break when Aurora arrives. `--tamper-protection enforce` blocks Falco, Tetragon and bpftrace while Aurora runs, and on a kernel built without BTF the service stops at startup.

## Linux system log

| Property | Detail |
| --- | --- |
| Written when | A daemon, the kernel or a command such as `logger` sends a message to syslog or the systemd journal |
| Not written when | A service logs to its own file, or passes journald's limit of 10,000 messages in 30 seconds, which rises with free disk space |
| Setting | On by default. rsyslog usually reads the journal files, so `Storage=none` in `journald.conf` cuts it off |

Any program that can log can trigger a syslog rule. The sender chooses the text, so check the journal's `_COMM` or `_EXE` field during triage, which journald fills in itself.

Journald's lines about [clock changes](https://detection.studio/docs/deeper/time-tampering) and [deleted journals](https://detection.studio/docs/deeper/log-tampering) can trail the change on a quiet host. It checks both when it stores the next message. The wording belongs to systemd's source and can change between versions.

Rules that read it: [Log tampering](https://detection.studio/docs/deeper/log-tampering), [Time tampering](https://detection.studio/docs/deeper/time-tampering).

## sshd logins

| Property | Detail |
| --- | --- |
| Written when | sshd accepts or rejects a login, meets an unknown user name, or loses the client before it logs in |
| Not written when | A client offers a key that a valid account doesn't accept, at the default `LogLevel INFO` |
| Written on | `/var/log/auth.log` on Debian, `/var/log/secure` on Red Hat |
| Setting | `LogLevel INFO`, the default. `VERBOSE` adds each rejected key, and the file and line that held an accepted one |

`Invalid user` appears once per connection, at the first authentication request, whatever the method. The words `invalid user` inside a `Failed password` line cover more. sshd also uses them for a real account that `AllowUsers`, `DenyUsers` or a missing shell shuts out, next to a line saying `User jdoe from 192.0.2.44 not allowed because` and the reason.

A wrong password at a PAM keyboard-interactive prompt logs `PAM: Authentication failure for`, so a [spray rule](https://detection.studio/docs/deeper/spraying) on `Failed password` misses it. Since OpenSSH 9.8 these lines come from a program named `sshd-session`, which breaks parsers that expect `sshd`.

Rules that read it: [Password spraying](https://detection.studio/docs/deeper/spraying).

## macOS process creation

| Property | Detail |
| --- | --- |
| Written when | A Mac process starts a program through `execve` or `posix_spawn` while a sensor subscribes to Endpoint Security exec events |
| Not written when | A shell runs a builtin or forks without starting a program, or the sensor falls behind and the kernel drops events |
| Setting | An EDR sensor with Apple's Endpoint Security entitlement, running as root and granted privacy approval |

On macOS, `Image` and `CommandLine` should come from `event.exec.target`, the program that replaced the caller. Each exec notification also describes the program that made the call. The message gives the parent's process ID and audit token but no path or arguments, so a rule on `ParentCommandLine`, such as the [ClickFix](https://detection.studio/docs/deeper/clickfix) one, depends on the sensor remembering the parent's own start.

The `script` field is filled for `./install.sh` and empty for `bash install.sh`. Sensors can spot dropped events from gaps in `seq_num`. Apple's `eslogger` command prints the raw events on a test Mac.

Rules that read it: [ClickFix and fake CAPTCHAs](https://detection.studio/docs/deeper/clickfix), [Fake macOS password prompts](https://detection.studio/docs/deeper/macos-password-prompts), [Log tampering](https://detection.studio/docs/deeper/log-tampering), [LOLBin downloads](https://detection.studio/docs/deeper/lolbin-downloads).

## macOS file creation

| Property | Detail |
| --- | --- |
| Written when | A program creates a file, renames one into place or closes one that it changed, depending on which Endpoint Security events the sensor subscribes to |
| Not written when | The path is outside the folders that the sensor watches |
| Setting | An EDR sensor that records file events, with the launch folders in its policy |

Endpoint Security has separate events for a create, a rename and a close with changes, and vendors choose which of them become a "file created" record. Copy a property list into `~/Library/LaunchAgents`, move another one in and edit a third, then check which of the three reach your SIEM. A [launch agent](https://detection.studio/docs/deeper/launch-agents) rule needs all of them.

`Image` is the program that made the call. After `cp` or `tee` in a script, that is `/bin/cp` or `/usr/bin/tee`, and the script itself appears only in process events.

Rules that read it: [Launch agents and daemons](https://detection.studio/docs/deeper/launch-agents).

## References

- [Linux audit: rules, watches and hard-wired events](https://github.com/linux-audit/audit-userspace/blob/master/docs/audit.rules.7)
- [Linux audit: watch permissions and default rules in auditctl](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8)
- [Linux kernel: how a syscall becomes audit records](https://github.com/torvalds/linux/blob/master/kernel/auditsc.c)
- [Aurora Linux: event sources, fields and rule support](https://github.com/Nextron-Labs/aurora-linux/blob/master/docs/detection.md)
- [Sysmon for Linux: the file creation check](https://github.com/microsoft/SysmonForLinux/blob/main/ebpfKern/sysmonFileOpen.c)
- [Sysmon for Linux: TCP and UDP tracking](https://github.com/microsoft/SysmonForLinux/blob/main/networkTracker.cpp)
- [OpenSSH: login messages in auth.c](https://github.com/openssh/openssh-portable/blob/master/auth.c)
- [systemd: journald.conf](https://github.com/systemd/systemd/blob/main/man/journald.conf.xml)
- [Apple: es_event_close_t](https://developer.apple.com/documentation/endpointsecurity/es_event_close_t)
- [Apple: es_event_exec_t](https://developer.apple.com/documentation/endpointsecurity/es_event_exec_t)
