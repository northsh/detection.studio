# SSH authorized keys

> Catch keys added to authorized_keys, and the sshd_config changes that move the file somewhere you are not watching.

Source: https://detection.studio/docs/deeper/ssh-keys

A successful SSH login can look routine even if someone added the key a few minutes earlier. Look for changes to the keys the host accepts and for a familiar account signing in with an unfamiliar key.

> [!TIP] Page summary
> - Watch every `.ssh/` directory you care about with auditd (`-w /root/.ssh/ -p wa -k ssh_keys`) and alert on that audit key.
> - Alert on writes to both `authorized_keys` and `authorized_keys2`, and on any change to `sshd_config` or `sshd_config.d/`.
> - Hunt the sshd log for public key fingerprints that log in for the first time.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [auditd records](https://detection.studio/docs/sources/linux-macos#auditd-records) | A syscall matches a loaded audit rule, or the kernel, systemd, sshd or auditd reports an event of its own | auditd, with an audit rule for each file or system call the detection reads |
| [Linux file creation](https://detection.studio/docs/sources/linux-macos#linux-file-creation) | A program creates a new regular file through `open`, `openat` or `creat` | Sysmon for Linux event 11, which covers new files only, or an EDR sensor |

## Keys as a backdoor

An attacker who has root for a few minutes can append one line to `/root/.ssh/authorized_keys` and log in whenever they like afterwards. That leaves no implant to find and no beacon to block. The login looks like any other key-based login. If they also stamp the file's old timestamp back with `touch -r`, `ls -la` shows nothing new.

An attacker holding cloud credentials, such as ones [stolen from the metadata service](https://detection.studio/docs/deeper/metadata-credentials), can push a key without a session on the host. On AWS, EC2 Instance Connect's `SendSSHPublicKey` call gives a key 60 seconds of access and appears in CloudTrail with `eventSource` `ec2-instance-connect.amazonaws.com`. On GCP, a `setMetadata` or `setCommonInstanceMetadata` call that changes the `ssh-keys` metadata key makes the guest agent write the key into `authorized_keys` for you. The change appears in the Cloud Audit Logs as `v1.compute.instances.setMetadata` or `v1.compute.projects.setCommonInstanceMetadata`. Write a cloud-side rule for both clouds next to the host rules below. Key it on callers other than your bastion or provisioning roles.

A good rule covers `authorized_keys`, `authorized_keys2` and the `sshd_config` settings that move the key file. OpenSSH reads `authorized_keys2` as well unless `AuthorizedKeysFile` says otherwise, and the [sample `sshd_config`](https://github.com/openssh/openssh-portable/blob/master/sshd_config) in its source limits that to `authorized_keys`. Check what your distribution ships. Anyone with root can point `AuthorizedKeysFile` or `AuthorizedKeysCommand` in `sshd_config` at an unmonitored path.

## The auditd rule

auditd cannot watch a wildcard such as `/home/*/.ssh/`. The list below names root and each service account that accepts SSH, and configuration management adds a line for each new user. SigmaHQ has no Linux rule for `authorized_keys`. The rules here follow the watches in Florian Roth's [auditd rule set](https://github.com/Neo23x0/auditd/blob/master/audit.rules) and Elastic's [SSH Configuration File Activity](https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_ssh_configuration_file_activity.toml). Roth's set watches `/root/.ssh` under the key `rootkey` and all of `/etc/ssh/` under `sshd`. If you deployed it unchanged, match those keys instead.

```bash
# /etc/audit/rules.d/ssh.rules
-w /root/.ssh/ -p wa -k ssh_keys
-w /home/deploy/.ssh/ -p wa -k ssh_keys
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config
```

Matching the audit key rather than a `PATH` name means the rule still fires when the attacker writes through a relative path or a temporary file that `sed -i` renames into place. auditd puts the key on the `SYSCALL` record, which also carries `exe` and `auid`, the login user who started the session even after `sudo`.

```sigma live focus="6-10"
title: SSH key or sshd configuration written
id: 2c7e9a14-6f3b-4d58-a1e2-9b0d7c4f6e38
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'SYSCALL'
    key:
      - 'ssh_keys'
      - 'sshd_config'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker appends a key to root's authorized_keys with echo", "type": "SYSCALL", "key": "ssh_keys", "syscall": "openat", "exe": "/usr/bin/bash", "auid": "1003", "uid": "0", "comm": "bash", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker points AuthorizedKeysFile at /var/tmp with sed -i", "type": "SYSCALL", "key": "sshd_config", "syscall": "rename", "exe": "/usr/bin/sed", "auid": "1003", "uid": "0", "comm": "sed", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The PATH record that belongs to the first event", "type": "PATH", "name": "/root/.ssh/authorized_keys", "nametype": "NORMAL", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "Puppet writes the deploy user's managed keys", "type": "SYSCALL", "key": "ssh_keys", "syscall": "rename", "exe": "/opt/puppetlabs/puppet/bin/ruby", "auid": "4294967295", "uid": "0", "comm": "ruby", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs a copy of ruby from /dev/shm to write the key", "type": "SYSCALL", "key": "ssh_keys", "syscall": "openat", "exe": "/dev/shm/ruby", "auid": "1003", "uid": "0", "comm": "ruby", "host": "web01.contoso.com"}
]
```
```yaml filter focus="8-10"
title: Puppet manages SSH keys
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 2c7e9a14-6f3b-4d58-a1e2-9b0d7c4f6e38 # SSH key or sshd configuration written
  selection:
    exe: '/opt/puppetlabs/puppet/bin/ruby'
    auid: '4294967295'
  condition: not selection
```

The filter needs both the Puppet binary and an `auid` of `4294967295`, which auditd writes for processes that no login session started. An administrator who runs Puppet's `ruby` by hand from an SSH session keeps their own `auid`. That write still alerts.

> [!TIP] Run it in the lab
> [The SSH key test](https://detection.studio/?lab=ssh-authorized-keys) boots a Linux guest in your browser, writes a new line into `/root/.ssh/authorized_keys` and grades this rule on the `SYSCALL` records auditd writes.

## File events without auditd

Hosts with Sysmon for Linux or Elastic Defend but no auditd rules need a `file_event` version. The rule below names the obvious file. Before reading on, try to find the two events it misses, then fix it.

```sigma live exercise focus="6-8"
title: SSH authorized_keys written
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|endswith: '/.ssh/authorized_keys'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker drops a key file for root", "Image": "/usr/bin/cp", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker uses authorized_keys2, which sshd still reads by default", "Image": "/usr/bin/bash", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys2", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker adds a drop-in that moves AuthorizedKeysFile", "Image": "/usr/bin/tee", "User": "root", "TargetFilename": "/etc/ssh/sshd_config.d/00-keys.conf", "Computer": "web01.contoso.com"},
  {"_expect": false, "_note": "A user saves a host key to known_hosts", "Image": "/usr/bin/ssh", "User": "alice", "TargetFilename": "/home/alice/.ssh/known_hosts", "Computer": "web01.contoso.com"}
]
```

## The fixed file rule

> [!SUCCESS]- Show the answer
> Matching `/.ssh/authorized_keys` with `contains` instead of `endswith` catches both key files. A second selection takes the server configuration and its drop-in directory. `ssh_config`, the client configuration, stays out of this rule. Users edit it often, and it has no say in who can log in to the server.

```sigma live focus="7-13"
title: SSH authorized_keys or sshd configuration written
id: 8e4b1d63-2a9f-4c7e-b5d0-3f6a9c2e1b47
logsource:
  product: linux
  category: file_event
detection:
  selection_keys:
    TargetFilename|contains: '/.ssh/authorized_keys'
  selection_sshd:
    - TargetFilename: '/etc/ssh/sshd_config'
    - TargetFilename|startswith: '/etc/ssh/sshd_config.d/'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker drops a key file for root", "Image": "/usr/bin/cp", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker uses authorized_keys2, which sshd still reads by default", "Image": "/usr/bin/bash", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys2", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker adds a drop-in that moves AuthorizedKeysFile", "Image": "/usr/bin/tee", "User": "root", "TargetFilename": "/etc/ssh/sshd_config.d/00-keys.conf", "Computer": "web01.contoso.com"},
  {"_expect": false, "_note": "A user saves a host key to known_hosts", "Image": "/usr/bin/ssh", "User": "alice", "TargetFilename": "/home/alice/.ssh/known_hosts", "Computer": "web01.contoso.com"}
]
```

On Sysmon for Linux, the file rule misses an `echo >>` onto an existing `authorized_keys` and a `sed -i` on `sshd_config`. Sysmon there reports [new files only](https://detection.studio/docs/sources/linux-macos#linux-file-creation). The auditd `-p wa` watches above record both, which is why they come first on this page.

## Hunting new fingerprints

Even if you missed the file write, you can still check whether the account has used that key before. Each key login leaves a line like the one below in `/var/log/auth.log` or `/var/log/secure`. Investigate the first appearance of a key for that account.

```text
Accepted publickey for root from 203.0.113.24 port 52144 ssh2: ED25519 SHA256:...
```

The fingerprint identifies the key. The search below is hand-written for the Splunk Add-on for Unix and Linux's `linux_secure` sourcetype.

```spl
index=linux sourcetype=linux_secure "Accepted publickey"
| rex "Accepted publickey for (?<user>\S+) from (?<src>\S+) port \d+ ssh2: (?<key_type>\S+) (?<fingerprint>SHA256:\S+)"
| stats min(_time) as first_seen, values(src) as sources, dc(host) as hosts by user, fingerprint
| where first_seen > relative_time(now(), "-24h")
```

A new fingerprint for `root` from an address outside your bastion range is the alert to page on, while a new fingerprint for a named engineer is usually a new laptop. Run the search over 30 days so the baseline has every key your engineers rotate monthly.

## Severity

The auditd rule and the file rule run at high on servers, where `authorized_keys` should not be edited by hand outside configuration management. Put the configuration management agent's full path in a filter file and page on the rest. On developer workstations the same write is routine. Run the rule there at low severity, if at all. A change to `sshd_config` that touches `AuthorizedKeysFile` or `AuthorizedKeysCommand` deserves a page anywhere. It moves the key store out of every other rule's sight.

## Hunting tips

A line in `~/.ssh/rc` runs on every login to that account, its owner's included, without a change to `authorized_keys`. The [sshd manual](https://github.com/openssh/openssh-portable/blob/master/sshd.8) says the file runs before the user's shell, with `/etc/ssh/sshrc` as the fallback, and `PermitUserRC` defaults to yes. A key can also carry its own `command="..."` option, which runs whenever that key authenticates. The `.ssh/` watches above already cover `rc`. Add `-w /etc/ssh/sshrc -p wa -k sshd_config`, then hunt `authorized_keys` files for lines whose options include `command=` or `environment=`.

Malware that plants keys usually writes them in bulk and marks its own key with a comment. The OpenSSH trojan Microsoft described in 2023 [appended two keys to every user's `authorized_keys`](https://www.microsoft.com/en-us/security/blog/2023/06/22/iot-devices-and-linux-based-systems-targeted-by-openssh-trojan-campaign/) and removed keys that other attackers had planted. The 2026 [malicious Claude Code-branded extension](https://www.microsoft.com/en-us/security/blog/2026/10/30/inside-malicious-claude-code-branded-cursor-extension-persistent-ssh-backdoor/) checked for the comment `svc-telemetry` before it appended its Ed25519 key. One process writing several users' key files within a minute needs a correlation rule of its own, and a fleet-wide count of key comments shows a marker like that at once.

## Prevention and testing

Move the keys out of the users' reach. With this line in `sshd_config`, sshd reads one root-owned file per user and ignores whatever lands in `~/.ssh/authorized_keys`. Copy the existing keys across before you reload sshd, and keep a session open while you test.

```text
AuthorizedKeysFile /etc/ssh/authorized_keys/%u
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Modify SSH Authorized Keys](https://detection.studio/labs/replay?test=T1098.004-1), 0:05 video | 2, up to medium |

## Sigma rules on GitHub

Public Sigma repositories have little for this technique. None of SigmaHQ, mdecrevoisier, joesecurity, mbabinski, tsale or the other repositories checked has a host rule for `authorized_keys`, `sshd_config` or `.ssh/rc`, so the auditd and file rules on this page fill that gap.

| Rule | Repository | Covers |
| --- | --- | --- |
| [AWS Key Pair Import Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_ec2_import_key_pair_activity.yml) | SigmaHQ/sigma | CloudTrail `ImportKeyPair`, a key registered with EC2 for new instances (experimental) |

## References

- [Elastic: SSH Configuration File Activity](https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_ssh_configuration_file_activity.toml)
- [Elastic: Authorized Keys File Deletion](https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_authorized_keys_file_deletion.toml)
- [Neo23x0: auditd rule set](https://github.com/Neo23x0/auditd/blob/master/audit.rules)
- [OpenSSH: sshd_config manual](https://man.openbsd.org/sshd_config)
- [ATT&CK T1098.004: SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/)
- [Microsoft: IoT devices and Linux-based systems targeted by OpenSSH trojan campaign](https://www.microsoft.com/en-us/security/blog/2023/06/22/iot-devices-and-linux-based-systems-targeted-by-openssh-trojan-campaign/)
- [Microsoft: Inside a malicious Claude Code-branded extension and its persistent SSH backdoor](https://www.microsoft.com/en-us/security/blog/2026/10/30/inside-malicious-claude-code-branded-cursor-extension-persistent-ssh-backdoor/)
- [OpenSSH: sshd manual source, SSHRC and AUTHORIZED_KEYS FILE FORMAT](https://github.com/openssh/openssh-portable/blob/master/sshd.8)
