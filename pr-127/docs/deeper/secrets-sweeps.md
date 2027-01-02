# Secrets sweeps

> Count distinct credential stores read by one identity, and exclude each store's owning tool with a filter.

Source: https://detection.studio/docs/deeper/secrets-sweeps

> [!TIP] Page summary
> - Put an auditd read watch on each credential store, with one key per store: `cred_aws`, `cred_kube`, `cred_ssh` and so on.
> - Exclude each store's owning tool from its own store with a [filter file](https://detection.studio/docs/filtering), pinned to full paths.
> - Alert when one login identity on one host reads 3 or more distinct stores within 10 minutes.

A developer and an intruder might both read the same AWS credentials file. Look at which other stores the account opens over the next few seconds.

On a developer laptop or build worker, an intruder often starts by reading the secrets within reach. A human might run a script. An autonomous agent might list the home directory, run `cat` on likely files and move to the next store.

In its account of the 2026 Hugging Face breach, Elastic describes how an agent collected cloud and cluster credentials from a compromised worker and maps that activity to the detections that cover it ([Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). ATT&CK tracks it as [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/).

Reads of the credential files are hard for an attacker to avoid. That puts them high on the [Pyramid of Pain](https://detection.studio/docs/behaviour). The attacker can rename the binary, switch from `cat` to Python, or encode every command, but to get the secrets they still have to open files at fixed paths.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [auditd records](https://detection.studio/docs/sources/linux-macos#auditd-records) | A syscall matches a loaded audit rule, or the kernel, systemd, sshd or auditd reports an event of its own | auditd, with an audit rule for each file or system call the detection reads |

## Watch the stores

Credential file reads on Linux come from auditd watches, matched through the `key` field. Sigma has no `file_access` category there. SigmaHQ's Linux rules split into `auditd`, `builtin`, `file_event`, `network_connection` and `process_creation`, and `file_event` covers file creation only. Its [auditd rules](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/lnx_auditd_susp_c2_commands.yml) match on `key` the same way. The watches below give each store its own key.

```text
-w /home/alice/.aws/credentials      -p r -k cred_aws
-w /home/alice/.config/gcloud        -p r -k cred_gcp
-w /home/alice/.azure                -p r -k cred_azure
-w /home/alice/.kube/config          -p r -k cred_kube
-w /home/alice/.docker/config.json   -p r -k cred_docker
-w /home/alice/.git-credentials      -p r -k cred_git
-w /home/alice/.ssh                  -p r -k cred_ssh
```

Watches take fixed paths. Generate these lines per user from your configuration management. Project `.env` files and browser profiles have no fixed path, so cover them with EDR (endpoint detection and response) file-open telemetry instead. The key appears on the `SYSCALL` record, which also carries `exe`, `auid` (the login identity, which survives `sudo` and new shells) and `node` (the host, when `name_format` is set).

## Common rule failures

The first rule you'd write alerts on any read of the AWS credentials file. Three reads arrive in a morning: the AWS CLI, the Terraform AWS provider, and `cat` run by an agent.

```sigma live exercise focus="6-9"
title: AWS credentials file read
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: SYSCALL
    key: cred_aws
  condition: selection
level: high
```
```json events
[
  {"_expect": false, "_note": "aws cli", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/local/aws-cli/v2/2.22.0/dist/aws", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "terraform provider", "type": "SYSCALL", "key": "cred_aws", "exe": "/home/alice/infra/.terraform/providers/registry.terraform.io/hashicorp/aws/5.80.0/linux_amd64/terraform-provider-aws_v5.80.0_x5", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "agent cat", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"}
]
```

The AWS CLI and SDKs read that file whenever they load a profile. This rule fires on routine work all day. Before reading on, try to make the two tool reads pass without losing the `cat` read, then ask what your fix does when the agent runs `python3 -c "print(open(...).read())"` instead.

Filtering on `exe` doesn't fix this. One read of one store cannot tell a sweep from a deploy. An allowlist handles the CLI but not Python, because `gcloud`, boto3 scripts and the agent all run as `/usr/bin/python3`, and excluding the interpreter excludes the attacker. A blocklist of `cat`, `grep` and `head` fails the other way. The agent switches tool and the rule goes quiet, as [renamed binaries](https://detection.studio/docs/deeper/renamed) shows.

## Count distinct stores

> [!SUCCESS]- Show the answer
> A sweep reads many stores, and a working engineer reads one or two through the tools that own them. So the base rule matches a read of any store, a filter removes each owning tool reading its own store, and a `value_count` correlation counts distinct keys per identity and host. The [password spraying](https://detection.studio/docs/deeper/spraying) page explains `value_count`, `group-by` and the bucket effect of `timespan`.

```sigma live focus="7-10,13-24"
title: Credential store read
id: 6f1c2a4e-8b3d-4c7a-9e2f-1d5b7c9a3e60
name: credential_store_read
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: SYSCALL
    key|startswith: 'cred_'
  condition: selection
level: informational
---
title: Secrets sweep by one identity
correlation:
  type: value_count
  rules:
    - credential_store_read
  group-by:
    - node
    - auid
  timespan: 10m
  condition:
    field: key
    gte: 3
level: high
```
```json events
[
  {"_expect": false, "_note": "aws cli, own store", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/local/aws-cli/v2/2.22.0/dist/aws", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "kubectl, own store", "type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "git helper, own store", "type": "SYSCALL", "key": "cred_git", "exe": "/usr/lib/git-core/git-credential-store", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "agent cat", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "agent python", "type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/python3", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "kubectl copied to /tmp", "type": "SYSCALL", "key": "cred_kube", "exe": "/tmp/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "kubectl reading ssh keys", "type": "SYSCALL", "key": "cred_ssh", "exe": "/usr/bin/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "PATH record, no key", "type": "PATH", "name": "/home/alice/.aws/credentials", "node": "dev01.contoso.com"}
]
```
```yaml filter focus="8-21"
title: Owning tools read their own store
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 6f1c2a4e-8b3d-4c7a-9e2f-1d5b7c9a3e60 # Credential store read
  owner_aws:
    key: cred_aws
    exe|startswith: '/usr/local/aws-cli/'
  owner_kube:
    key: cred_kube
    exe: '/usr/bin/kubectl'
  owner_docker:
    key: cred_docker
    exe: '/usr/bin/docker'
  owner_git:
    key: cred_git
    exe: '/usr/lib/git-core/git-credential-store'
  owner_ssh:
    key: cred_ssh
    exe: '/usr/bin/ssh'
  condition: not 1 of owner_*
```
```json replay
[
  {"note": "One account reads three stores in four seconds", "alert": true, "every": "2s", "events": [
    {"type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/python3", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_ssh", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"}
  ]},
  {"note": "A developer uses aws, kubectl and git, each reading its own store", "alert": false, "every": "20s", "events": [
    {"type": "SYSCALL", "key": "cred_aws", "exe": "/usr/local/aws-cli/v2/2.22.0/dist/aws", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_git", "exe": "/usr/lib/git-core/git-credential-store", "auid": "1000", "node": "dev01.contoso.com"}
  ]},
  {"note": "A backup script reads the AWS store thirty times", "alert": false, "every": "10s", "events": [
    {"_times": 30, "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/tar", "auid": "1000", "node": "dev01.contoso.com"}
  ]}
]
```

Each filter selection pairs a tool with its own store, so `kubectl` reading `~/.ssh` still counts, and a copy of `kubectl` in `/tmp` fails the pinned path. The test events check which reads reach the count, and the replay runs the threshold. Python stays in the count on purpose. `gcloud` and a boto3 script add one store each, and an agent reading three stores through Python crosses the threshold.

Compare the first two runs in the replay. In the first, one account reads AWS, Kubernetes and SSH secrets in four seconds. The rule counts 3 distinct keys for `auid` 1000 on `dev01.contoso.com`. In the second run, the engineer uses the CLI, `kubectl` and `git`. The filter excludes those reads because each tool accesses its own store.

> [!NOTE] Backend support
> Splunk and ES|QL convert the correlation. Backends without correlation support, such as the Defender KQL backend, need the base rule plus a scheduled count in the platform.

## Choosing the grouping

You should group the count by `auid`. A per-process count stays at 1 when an agent starts a new shell for every command. Each `cat` then has a fresh PID and parent. The login identity stays the same for the whole session, including after `sudo`. On build workers and containers `auid` is often unset (`4294967295`), which groups every daemon on the host together. On a worker that should not read these stores at all, you can drop the threshold to 1.

> [!FIELD] Elastic Security Labs, 2026
> Elastic's [Hugging Face breach mapping](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) argues for detections keyed on outcomes, such as credential paths, over trusting a whole tool or worker process tree. The agent ran across many short-lived sandboxes, so each host saw a short burst, and a 10-minute window fits that burst. A slow human operator needs a second rule with a longer window.

A sweep that also uses a scanner such as `trufflehog` shows up in process creation as well. SigmaHQ's [credential scanner rule](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_script_interpretor_spawn_credential_scanner.yml) covers that path from the Shai-Hulud npm worm, and pairs well with this count.

## Hunting tips

A TruffleHog scan on a host you can't see, such as a contractor laptop or a CI runner you don't own, still shows up in CloudTrail. TruffleHog checks every AWS key it finds by calling `sts:GetCallerIdentity`, and its source replaces the AWS SDK's user agent with `TruffleHog`. The call lands in the account that owns the key, from the machine that ran the scan. SigmaHQ's TruffleHog STS rule below catches it unless the operator passes `--no-verification`, and it's one of the few signals you get from a sweep that happened outside your estate.

A file watch misses the credentials that a sweep takes from metadata endpoints and CLI commands. Microsoft's Shai-Hulud 2.0 analysis lists `~/.aws/credentials` and `~/.aws/config` next to probes of the instance metadata service at `169.254.169.254`, the ECS endpoint at `169.254.170.2`, and a shell under Bun running `az account get-access-token` and `azd auth token`. Pair this page's count with a process rule for token-printing CLI commands under a package manager or script runtime, and with the [metadata credential](https://detection.studio/docs/deeper/metadata-credentials) rules.

## Prevention and testing

A sweep gains little from a token that has already expired. Sign in to AWS through IAM Identity Center, so the credentials on disk expire within hours, and watch `~/.aws/sso/cache` and `~/.aws/cli/cache`, where the CLI keeps them. Move Docker and Git passwords into the system keychain with a credential helper.

To test the count, open three watched files from one session. `head -c 0` opens a file and prints none of it.

```bash
head -c 0 ~/.aws/credentials
head -c 0 ~/.kube/config
head -c 0 ~/.docker/config.json
```

The rule should alert once, with three different keys. The Atomic Red Team tests for T1552.001 that start with `find` only list the paths. They open nothing, so a watch on reads stays quiet.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Find AWS credentials](https://detection.studio/labs/replay?test=T1552.001-1), 0:07 video | 2, up to medium |
| [Find GCP credentials](https://detection.studio/labs/replay?test=T1552.001-16), 0:08 video | 4, up to medium |
| [Find HashiCorp Vault token files](https://detection.studio/labs/replay?test=T1552.001-22), 0:06 video | 3, up to medium |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [AWS STS GetCallerIdentity Enumeration Via TruffleHog](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_sts_getcalleridentity_trufflehog.yml) | SigmaHQ/sigma | TruffleHog's key check in CloudTrail, by user agent (experimental) |
| [PUA - TruffleHog Execution - Linux](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_pua_trufflehog.yml) | SigmaHQ/sigma | TruffleHog run against Git, Docker images, S3 and SaaS sources (experimental) |
| [Credentials In Files - Linux](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/execve/lnx_auditd_find_cred_in_files.yml) | SigmaHQ/sigma | `grep` for `password` in auditd `EXECVE` records, the manual sweep |
| [Credentials In Files](https://github.com/SigmaHQ/sigma/blob/master/rules/macos/process_creation/proc_creation_macos_find_cred_in_files.yml) | SigmaHQ/sigma | The same `grep`, plus LaZagne, on macOS developer laptops |
| [Linux Recon Indicators](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_recon_indicators.yml) | SigmaHQ/sigma | `find` for `.htpasswd` files and SUID binaries |
| [Shai-Hulud Malicious GitHub Workflow Creation](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2025/Malware/Shai-Hulud/file_event_lnx_mal_shai_hulud_workflow.yml) | SigmaHQ/sigma | The workflow file the worm writes to exfiltrate GitHub secrets (experimental) |

## References

- [Elastic Security Labs: Hugging Face breach, mapping AI agent tactics](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)
- [ATT&CK T1552.001: Credentials In Files](https://attack.mitre.org/techniques/T1552/001/)
- [SigmaHQ: Network Or Data Transfer Tool Execution Via Auditd Watch](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/lnx_auditd_susp_c2_commands.yml)
- [SigmaHQ: Script Interpreter Spawning Credential Scanner](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_script_interpretor_spawn_credential_scanner.yml)
- [Neo23x0: auditd best practice configuration](https://github.com/Neo23x0/auditd)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Microsoft: Shai-Hulud 2.0 detection and defense guidance](https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/)
- [TruffleHog: AWS access key detector source](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/aws/access_keys/accesskey.go)
