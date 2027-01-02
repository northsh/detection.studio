# LD_PRELOAD rootkits

> Catch writes to /etc/ld.so.preload and LD_PRELOAD on the command line, from the kernel side where a userland rootkit cannot hide them.

Source: https://detection.studio/docs/deeper/ld-preload

> [!TIP] Page summary
> - Watch `/etc/ld.so.preload` with auditd (`-w /etc/ld.so.preload -p wa -k ld_preload`) and alert on the key at high severity.
> - Add a process rule for `LD_PRELOAD=` in `sh -c` and `env` command lines, which is where a one-off preload shows up.
> - When you triage a host, read the file with a static binary and take the writer from the audit trail, because every dynamically linked tool on that host may be lying.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [auditd records](https://detection.studio/docs/sources/linux-macos#auditd-records) | A syscall matches a loaded audit rule, or the kernel, systemd, sshd or auditd reports an event of its own | auditd, with an audit rule for each file or system call the detection reads |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |

## One line that changes every process

The glibc loader reads `/etc/ld.so.preload` before it starts any dynamically linked program, and loads every library listed there into that process. A rootkit such as libprocesshider or Jynx2 needs one path in that file and from then on runs inside `ls`, `ps`, `netstat` and `sshd`. Depending on the family, it hooks `readdir` to hide its own files and processes and hides its own line when something reads `/etc/ld.so.preload`. Symbiote, another preloaded library, also filters the attacker's connections out of `/proc/net/tcp`.

The detection has to come from below userland, and auditd records the write in the kernel before the rootkit is active. Forward the record off the host as it is written, since root can edit the local log afterwards. An endpoint detection and response (EDR) agent that reads files through libc on an infected host sees what the rootkit allows it to see, so the kernel's record of the write is the evidence to trust.

## Matching the PATH record

SigmaHQ's [Modification of ld.so.preload](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/path/lnx_auditd_ld_so_preload_mod.yml) matches the `PATH` record that auditd writes for the file. The test events are three ways an attacker with root writes the file.

```sigma live exercise focus="6-9"
title: Modification of ld.so.preload
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'PATH'
    name: '/etc/ld.so.preload'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "echo /lib/x86_64-linux-gnu/libsystem.so > /etc/ld.so.preload", "type": "PATH", "name": "/etc/ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "cd /etc && echo /usr/lib/libntp.so > ld.so.preload", "type": "PATH", "name": "ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The installer writes through a relative path from /tmp", "type": "PATH", "name": "../etc/ld.so.preload", "nametype": "NORMAL", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "An administrator adds a library directory to ld.so.conf.d", "type": "PATH", "name": "/etc/ld.so.conf.d/contoso.conf", "nametype": "CREATE", "host": "web01.contoso.com"}
]
```

The relative paths get through, because auditd writes the path as the program passed it to the system call and puts the working directory in a separate `CWD` record. Before reading on, try to fix the rule so that every spelling of the path matches.

## The fixed auditd rule

> [!SUCCESS]- Show the answer
> A suffix match on `name` handles relative paths, but the watch key is sturdier. auditd attaches the watch to the file itself, so the key is written on the `SYSCALL` record however the attacker spells the path. That record also carries `exe` and `auid`. The `PATH` selection stays beside it for hosts that run Florian Roth's [auditd rule set](https://github.com/Neo23x0/auditd/blob/master/audit.rules), whose key for this file is `systemwide_preloads`.

```sigma live focus="7-15"
title: ld.so.preload written
id: 6d2f8b41-3c7a-4e95-b1d6-8a0e4c2f7b39
logsource:
  product: linux
  service: auditd
detection:
  selection_key:
    type: 'SYSCALL'
    key:
      - 'ld_preload'
      - 'systemwide_preloads'
  selection_path:
    type: 'PATH'
    name|endswith: 'ld.so.preload'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "echo /lib/x86_64-linux-gnu/libsystem.so > /etc/ld.so.preload", "type": "PATH", "name": "/etc/ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "cd /etc && echo /usr/lib/libntp.so > ld.so.preload", "type": "PATH", "name": "ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The installer writes through a relative path from /tmp", "type": "PATH", "name": "../etc/ld.so.preload", "nametype": "NORMAL", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The SYSCALL record for the same write, tagged by the watch", "type": "SYSCALL", "key": "ld_preload", "syscall": "openat", "exe": "/usr/bin/bash", "auid": "1003", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "An administrator adds a library directory to ld.so.conf.d", "type": "PATH", "name": "/etc/ld.so.conf.d/contoso.conf", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The Contoso APM agent installer registers its library", "type": "SYSCALL", "key": "ld_preload", "syscall": "openat", "exe": "/opt/contoso-apm/bin/apm-install", "auid": "4294967295", "host": "app03.contoso.com"}
]
```
```yaml filter focus="8-10"
title: Contoso APM agent preloads its library
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 6d2f8b41-3c7a-4e95-b1d6-8a0e4c2f7b39 # ld.so.preload written
  selection:
    exe: '/opt/contoso-apm/bin/apm-install'
    auid: '4294967295'
  condition: not selection
```

Some APM and monitoring agents install themselves through this file, so Elastic's [Modification of Dynamic Linker Preload Shared Object](https://github.com/elastic/detection-rules/blob/main/rules/linux/privilege_escalation_ld_preload_shared_object_modif.toml) excludes Dynatrace's `oneagentinstallaction`. Find yours in a week of audit logs and put it in the filter by full `exe` path and the unset `auid` of `4294967295`, which marks a process that no login session started. 

The filter can only remove `SYSCALL` records, so the `PATH` record of a legitimate install still alerts unless you drop `selection_path` on hosts where the watch key is deployed. Accept one extra alert per agent upgrade.

> [!TIP] Run it in the lab
> [The ld.so.preload test in the lab](https://detection.studio/?lab=ld-preload) writes the file through an absolute and a relative path in a Linux guest in your browser, then grades this rule on the records auditd writes, and the write is harmless there because the guest's loader is musl, which doesn't read `/etc/ld.so.preload`.

## LD_PRELOAD on the command line

The `LD_PRELOAD` variable hooks one process and its children without touching `/etc`. An attacker sets it on a process they start, such as a second `sshd` that logs passwords. It does nothing to a setuid binary run by an ordinary user, because in secure-execution mode the loader ignores any `LD_PRELOAD` entry that contains a slash, so `LD_PRELOAD=/tmp/x.so sudo -l` gains nothing.

Privilege escalation through `sudo` does work, and it is easy to see because the variable is an argument in `sudo`'s command line. If `sudoers` carries `env_keep+=LD_PRELOAD`, then `sudo LD_PRELOAD=/tmp/x.so find` loads the library into a root process.

A plain `LD_PRELOAD=/tmp/x.so ./tool` typed into a shell is harder to see. As with a `/dev/tcp` redirection in a [reverse shell](https://detection.studio/docs/deeper/reverse-shells), the shell sets the variable itself and it doesn't appear in a command line. It shows up when an exploit wraps it in `sh -c` or uses `env`, which Elastic's [Unusual LD_PRELOAD/LD_LIBRARY_PATH Command Line Arguments](https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_ld_preload_cmdline.toml) catches.

```sigma live focus="6-18"
title: LD_PRELOAD set on a command line
logsource:
  product: linux
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '/bash'
      - '/dash'
      - '/sh'
      - '/zsh'
      - '/env'
      - '/sudo'
  selection_preload:
    CommandLine|contains: 'LD_PRELOAD='
  filter_optional_build:
    ParentImage|endswith:
      - '/make'
      - '/ninja'
  condition: all of selection_* and not 1 of filter_optional_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "A deploy user whose sudoers keeps LD_PRELOAD loads a library into root find", "Image": "/usr/bin/sudo", "ParentImage": "/usr/bin/bash", "CommandLine": "sudo LD_PRELOAD=/dev/shm/.x.so /usr/bin/find", "User": "deploy"},
  {"_expect": true, "_note": "A web exploit preloads a keylogging library into its own process", "Image": "/usr/bin/sh", "ParentImage": "/usr/sbin/apache2", "CommandLine": "sh -c LD_PRELOAD=/dev/shm/.x.so /tmp/.cache/agent", "User": "www-data"},
  {"_expect": true, "_note": "An attacker uses env to preload into sshd for a test login", "Image": "/usr/bin/env", "ParentImage": "/usr/bin/bash", "CommandLine": "env LD_PRELOAD=/var/tmp/libkeys.so /usr/sbin/sshd -p 2222", "User": "root"},
  {"_expect": false, "_note": "A build runs its tests with a sanitizer library", "Image": "/usr/bin/sh", "ParentImage": "/usr/bin/make", "CommandLine": "sh -c LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libasan.so.8 ./run-tests", "User": "builder"}
]
```

The command-line rule stays at medium, because sanitizers, `faketime` and some game launchers set `LD_PRELOAD` on purpose. It needs a week of tuning before it pages anyone. The `/etc/ld.so.preload` rule can page from day one.

> [!TIP]
> Elastic Defend can record chosen environment variables on every `exec`, even when a shell set them. The option is off by default. Elastic's [Unusual Preload Environment Variable Process Execution](https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_unusual_preload_env_vars.toml) rule asks you to set `linux.advanced.capture_env_vars` to `LD_PRELOAD,LD_LIBRARY_PATH` in the policy's advanced settings. The values then appear in `process.env_vars`, which catches the plain `LD_PRELOAD=/tmp/x.so ./tool` that a command-line rule misses.

## Patched dynamic loaders

A watch on `/etc/ld.so.preload` misses malware that patches the loader itself. Elastic's [Dynamic Linker Copy](https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_dynamic_linker_backup.toml) rule describes Linux malware that copies the loader binary, `ld-linux-x86-64.so.2`, before patching the loader to preload its own library, and cites Intezer's research on OrBit. Its sequence matches `cp`, `rsync` or `mv` taking the loader as an argument, followed by the same process creating a `.so` file within a minute.

Add auditd watches on the real loader files your distributions ship, so a write to the loader carries the same key as the fixed rule.

```text
-w /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 -p wa -k ld_preload
```

A glibc update writes there too, so filter it by the package manager's `exe` the way the APM agent is filtered above.

## Checking a suspect host

On a host you suspect, run checks the rootkit can't hook. A statically linked BusyBox, such as Debian's `busybox-static` package, ignores the preload file, so `busybox cat /etc/ld.so.preload` shows the real contents even when `cat` prints nothing. `ldd /bin/ls` lists the libraries the loader would map, including preloaded ones. Comparing the output with a known-good host of the same build is the quickest way to spot an extra entry. If `ldd` itself is hooked, image the disk and read the file offline. BlackBerry and Intezer's Symbiote report says it hooks `execve` to hide from `ldd`, so treat a clean `ldd` on a suspect host as weak evidence.

## Prevention and testing

Writing the file takes root, so sudo rules and patching are the real defence. Where nothing on your servers uses it, create `/etc/ld.so.preload` empty and run `chattr +i` on it. Root can undo that, but the attempt is one more command to catch.

An empty file loads nothing, so opening it for writing tests the watch safely. The second line sets the variable to an empty value for one command and should set off the command-line rule.

```bash
sudo sh -c ': >> /etc/ld.so.preload'
bash -c 'LD_PRELOAD= ls /dev/null'
```

If the first line created the file, remove it afterwards. The Atomic Red Team test for this file loads a real library into every new process on the host, so keep that one for a disposable machine.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Shared Library Injection via /etc/ld.so.preload](https://detection.studio/labs/replay?test=T1574.006-1), 0:05 video | 4, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Modification of ld.so.preload](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/path/lnx_auditd_ld_so_preload_mod.yml) | SigmaHQ/sigma | The auditd `PATH` record with the absolute path, the starting point of this page |
| [Code Injection by ld.so Preload](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/builtin/lnx_ldso_preload_injection.yml) | SigmaHQ/sigma | A keyword search for `/etc/ld.so.preload` in any Linux log, cheap and blind to relative paths |
| [macOS DYLD Injection Environment Variables in Process Launch](https://github.com/dcrowder252/threat-hunting-detections/blob/main/macOS/gatekeeper-tcc-dylib-hijacking/macos_dyld_injection_environment_variables.yml) | dcrowder252/threat-hunting-detections | The macOS form, `DYLD_INSERT_LIBRARIES` on a command line, with filters for Xcode simulator tooling, experimental |

## References

- [SigmaHQ: Modification of ld.so.preload](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/path/lnx_auditd_ld_so_preload_mod.yml)
- [SigmaHQ: Code Injection by ld.so Preload](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/builtin/lnx_ldso_preload_injection.yml)
- [Elastic: Modification of Dynamic Linker Preload Shared Object](https://github.com/elastic/detection-rules/blob/main/rules/linux/privilege_escalation_ld_preload_shared_object_modif.toml)
- [Elastic: Unusual LD_PRELOAD/LD_LIBRARY_PATH Command Line Arguments](https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_ld_preload_cmdline.toml)
- [Neo23x0: auditd rule set](https://github.com/Neo23x0/auditd/blob/master/audit.rules)
- [ld.so manual page](https://man7.org/linux/man-pages/man8/ld.so.8.html)
- [ATT&CK T1574.006: Dynamic Linker Hijacking](https://attack.mitre.org/techniques/T1574/006/)
- [Elastic: Dynamic Linker Copy](https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_dynamic_linker_backup.toml)
- [Elastic: Unusual Preload Environment Variable Process Execution](https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_unusual_preload_env_vars.toml)
- [Intezer: OrBit, a new undetected Linux threat](https://www.intezer.com/blog/incident-response/orbit-new-undetected-linux-threat/)
- [BlackBerry: Symbiote, a new nearly impossible to detect Linux threat](https://blogs.blackberry.com/en/2022/06/symbiote-a-new-nearly-impossible-to-detect-linux-threat)
- [Wiz: Linux rootkits explained, Part 1: Dynamic linker hijacking](https://www.wiz.io/blog/linux-rootkits-explained-part-1-dynamic-linker-hijacking)
