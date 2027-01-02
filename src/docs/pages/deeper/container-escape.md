---
icon: cloud
title: Container escapes
description: Catch privileged containers, host mounts, nsenter into PID 1 and direct calls to docker.sock from the host's process events.
badges: ["process_creation", "T1611", "T1610", "filters"]
attack: ["T1611", "T1610"]
---

> [!TIP] Page summary
> - Alert on `docker`, `podman` and `nerdctl` runs that ask for `--privileged`, `--pid=host`, `SYS_ADMIN` or a bind mount of `/`.
> - Add `nsenter` into PID 1 and `curl --unix-socket` against `docker.sock`, which reach the same result without the Docker CLI.
> - Exclude your monitoring agents in a [filter file](/docs/filtering) by image name and parent together, and raise a match from a non-root interactive shell to critical.

An alert about a privileged container tells you something about the access a workload may have to its host. To work out how it got that access, you'll need to know which program requested the container and whether your logs captured the options it used.

The examples below compare what a process rule can see on the host with what you may have to look up in the container runtime or Kubernetes audit log.

## Logs to collect

<LogsToCollect />

## From container root to host root

A user in the `docker` group, or an attacker in a container with the Docker socket mounted, can take the host without a kernel exploit. The boundary is a set of namespaces, capabilities and seccomp filters on a shared kernel. `--privileged` grants every capability, drops the seccomp and AppArmor profiles and exposes the host's devices. One command is enough:

```bash
# A root shell on the host's filesystem
docker run --privileged -v /:/host -it alpine chroot /host

# The mount, UTS, IPC and network namespaces of the host's init process
docker run --privileged --pid=host -it alpine nsenter -t 1 -m -u -i -n sh
```

Look for process creation on the host, whichever runtime started the container. The processes run on the host kernel, so Sysmon for Linux, auditd and Elastic Defend on the host record them. That includes the `nsenter` process running inside the new container.

## Common rule failures

Start with the case you'll recognise from the command line. The rule below follows Elastic's [Privileged Docker Container Creation](https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_potentially_overly_permissive_container_creation.toml) and looks for `docker run` with `--privileged`. Compare the events it picks up with those where you have to look elsewhere to tell how the container was configured.

```sigma live exercise focus="6-11"
title: Privileged container started
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: '/docker'
    CommandLine|contains|all:
      - ' run '
      - '--privileged'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "A user in the docker group mounts the host root and chroots into it", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "The same escape without --privileged, a root bind mount is enough", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run -v /:/host -it alpine chroot /host sh"},
  {"_expect": true, "_note": "Host PID namespace plus SYS_ADMIN, then nsenter into PID 1", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --pid=host --cap-add=SYS_ADMIN -it alpine nsenter -t 1 -m -u -i -n sh"},
  {"_expect": true, "_note": "Rootful podman with the same flags", "Image": "/usr/bin/podman", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "podman run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "From inside a container with docker.sock mounted, no Docker CLI needed", "Image": "/usr/bin/curl", "ParentImage": "/bin/sh", "User": "root", "CommandLine": "curl -s --unix-socket /var/run/docker.sock -X POST http://localhost/containers/create -H Content-Type:application/json -d @/tmp/c.json"},
  {"_expect": false, "_note": "A developer runs nginx on a published port", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "alice", "CommandLine": "docker run --rm -p 8080:80 nginx:1.27"}
]
```

The rule checks one binary for one flag and misses four of the five escapes. Before reading on, compare the flags in the events and list those that give a container access to the host. Then account for the two cases that bypass the Docker CLI.

## How to fix it

> [!SUCCESS]- Show the answer
> Match any of the three container CLIs with any flag that hands over the host. Those flags are privilege, the host PID namespace, the `SYS_ADMIN` capability or a bind mount of `/`. Matching `run` is unnecessary. These flags mean the same thing on `docker create`. Two more selections catch `nsenter` targeting PID 1, which is the host's init when the container shares the host PID namespace, and `curl` speaking to the Docker API over its socket.

```sigma live focus="7-45"
title: Container started with access to the host
id: 3f8c1a62-9d4e-4b70-a5e3-1c7b2d9e6f84
logsource:
  product: linux
  category: process_creation
detection:
  selection_cli_img:
    Image|endswith:
      - '/docker'
      - '/podman'
      - '/nerdctl'
  selection_cli_flag:
    CommandLine|contains:
      - '--privileged'
      - '--pid=host'
      - '--pid host'
      - 'SYS_ADMIN'
      - '--cap-add=ALL'
      - '--cap-add ALL'
      - 'apparmor=unconfined'
      - 'seccomp=unconfined'
      - '--device'
      - 'docker.sock:'
      - '-v /:/'
      - '--volume /:/'
      - '--volume=/:/'
      - 'source=/,'
  selection_nsenter_img:
    Image|endswith: '/nsenter'
  selection_nsenter_target:
    CommandLine|contains:
      - '-t 1 '
      - '--target 1 '
      - '--target=1 '
      - '/proc/1/ns/'
  selection_socket_img:
    Image|endswith: '/curl'
  selection_socket_api:
    CommandLine|contains|all:
      - '--unix-socket'
      - 'docker.sock'
  condition: all of selection_cli_* or all of selection_nsenter_* or all of selection_socket_*
level: high
```
```json events
[
  {"_expect": true, "_note": "A user in the docker group mounts the host root and chroots into it", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "The same escape without --privileged, a root bind mount is enough", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run -v /:/host -it alpine chroot /host sh"},
  {"_expect": true, "_note": "Host PID namespace plus SYS_ADMIN, then nsenter into PID 1", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --pid=host --cap-add=SYS_ADMIN -it alpine nsenter -t 1 -m -u -i -n sh"},
  {"_expect": true, "_note": "The nsenter process that runs inside that container", "Image": "/usr/bin/nsenter", "ParentImage": "/usr/bin/containerd-shim-runc-v2", "User": "root", "CommandLine": "nsenter -t 1 -m -u -i -n sh"},
  {"_expect": true, "_note": "nsenter names PID 1's mount namespace by its path", "Image": "/usr/bin/nsenter", "ParentImage": "/usr/bin/containerd-shim-runc-v2", "User": "root", "CommandLine": "nsenter --mount=/proc/1/ns/mnt -- /bin/bash"},
  {"_expect": true, "_note": "Rootful podman with the same flags", "Image": "/usr/bin/podman", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "podman run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "From inside a container with docker.sock mounted, no Docker CLI needed", "Image": "/usr/bin/curl", "ParentImage": "/bin/sh", "User": "root", "CommandLine": "curl -s --unix-socket /var/run/docker.sock -X POST http://localhost/containers/create -H Content-Type:application/json -d @/tmp/c.json"},
  {"_expect": true, "_note": "All capabilities, no AppArmor profile and the host disk as a device", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --cap-add=ALL --security-opt apparmor=unconfined --device /dev/sda1 -it alpine sh"},
  {"_expect": true, "_note": "A container gets the Docker socket, so it can start a privileged sibling", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run -v /var/run/docker.sock:/var/run/docker.sock -it docker:27-cli sh"},
  {"_expect": false, "_note": "A developer runs nginx on a published port", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "alice", "CommandLine": "docker run --rm -p 8080:80 nginx:1.27"},
  {"_expect": false, "_note": "An administrator enters a container's network namespace to debug it", "Image": "/usr/bin/nsenter", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "nsenter -t 48213 -n ss -tlnp"},
  {"_expect": false, "_note": "systemd starts the Prometheus node exporter, which needs the host's view", "Image": "/usr/bin/docker", "ParentImage": "/usr/lib/systemd/systemd", "User": "root", "CommandLine": "docker run -d --net=host --pid=host -v /:/host:ro,rslave quay.io/prometheus/node-exporter:latest --path.rootfs=/host"},
  {"_expect": true, "_note": "An attacker borrows the node exporter image for a writable host mount", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --pid=host -v /:/host -it --entrypoint sh quay.io/prometheus/node-exporter:latest"},
  {"_expect": true, "_note": "The same mount started from the user's own systemd unit", "Image": "/usr/bin/docker", "ParentImage": "/usr/lib/systemd/systemd", "User": "deploy", "CommandLine": "docker run --pid=host -v /:/host --entrypoint sh quay.io/prometheus/node-exporter:latest"}
]
```
```yaml filter focus="8-12"
title: Node exporter started by systemd
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 3f8c1a62-9d4e-4b70-a5e3-1c7b2d9e6f84 # Container started with access to the host
  selection:
    ParentImage: '/usr/lib/systemd/systemd'
    User: 'root'
    CommandLine|contains: 'quay.io/prometheus/node-exporter'
  condition: not selection
```

Look at the last two events before deciding what to exclude. The filter checks the image name, systemd as the parent and `root` as the user. Both events use the expected image, but one starts from a shell and the other uses `systemd --user`. An ordinary member of the `docker` group can use the same systemd binary that way, whereas writing a system unit takes root.

The new flags each hand the container a piece of the host. `--cap-add=ALL` grants every capability that `--privileged` would, `apparmor=unconfined` and `seccomp=unconfined` remove the two profiles that block most escapes, `--device` exposes a host disk the container can mount, and a bind mount of `docker.sock` lets the container ask the daemon for a privileged sibling.

Docker Compose keeps these flags off the command line. Its files set the same options as keys, such as `privileged: true` or `cap_add: [ALL]`, and `docker compose up` passes them to the daemon over the API. On hosts that run Compose, collect the daemon's events or scan the Compose files in the repository instead.

## Severity and the gaps

Run the rule at high, and raise it to critical when the parent is an interactive shell under a non-root user. That's a `docker` group member turning group membership into root, which Docker's documentation warns grants root-level privileges. CI runners that start `docker:dind` with `--privileged` belong in the filter file by their runner binary as the parent. Filtering them by user would also hide a compromised job, which runs as that same user.

The rule can't see a container created through the API by a program other than `curl`, such as a Python script using the Docker SDK. For that, watch `/var/run/docker.sock` connections from processes other than the Docker CLI and your orchestrator, or collect the Docker daemon's events. On Kubernetes, privileged pods and `hostPath` mounts of `/` show up in the API server's audit log, the source [Kubernetes exec](/docs/deeper/kubernetes-exec) builds on. That log is a better place to catch them than the node.

## Escapes without a flag

Two bugs give the same result as `--privileged` with a command line that looks clean. The record for [CVE-2022-0492](https://github.com/CVEProject/cvelistV5/blob/main/cves/2022/0xxx/CVE-2022-0492.json) describes a kernel flaw in which the cgroup v1 `release_agent` feature could be used to escalate privileges and bypass namespace isolation. Any write to a `release_agent` file from a process in a container should alert. Ordinary workloads don't write it. Add the path to the file monitoring you run on container hosts.

Check your hosts' runc version against the 1.1.12 fix for [CVE-2024-21626](https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2024/01/GHSA-xr7r-f8xq-vfvv/GHSA-xr7r-f8xq-vfvv.json), as a malicious image can use the bug without showing it on a command line. The advisory describes a file descriptor that runc 1.1.11 and earlier leaked into the container, so a working directory of `/proc/self/fd/7/` pointed into the host's filesystem. The number can change, and an image can hide the path behind an innocent-looking symlink. Add `-w /proc/self/fd/` and `--workdir=/proc/self/fd/` to the flag list to catch the cheap case.

## Testing the rule

Start a privileged container that exits at once. The fixed rule should alert on the `docker` command line. If it stays quiet, check that the user's processes are audited on that host.

```bash
docker run --rm --privileged alpine true
```

[Atomic Red Team](/docs/detection-as-code/deployment#run-one-atomic-by-hand)'s first T1611 test does the same through Kubernetes, then runs `nsenter --mount=/proc/1/ns/mnt` in the pod. It builds its own `kind` cluster. The rule should alert on the `nsenter` process on the node.

```powershell
$guid = '0b2f9520-a17a-4671-9dba-3bd034099fff'
Invoke-AtomicTest T1611 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1611 -TestGuids $guid
Invoke-AtomicTest T1611 -TestGuids $guid -Cleanup
```

## Sigma rules on GitHub

SigmaHQ has no host-side rule for the flags on this page. Its two escape rules read the Kubernetes audit log instead.

| Rule | Repository | Covers |
| --- | --- | --- |
| [Privileged Container Deployed](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_privileged_pod_creation.yml) | SigmaHQ/sigma | Pod creation with a `capabilities` field in the audit event |
| [Container With A hostPath Mount Created](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_hostpath_mount.yml) | SigmaHQ/sigma | Pod creation with a `hostPath` volume, the Kubernetes form of `-v /:/host` |
| [Container Residence Discovery Via Proc Virtual FS](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_container_residence_discovery.yml) | SigmaHQ/sigma | Reads of `/proc/*/cgroup`, `/proc/*/sched` and `/proc/2/`, the checks an attacker runs to learn they're in a container before trying to leave |

## References

- [Elastic: Privileged Docker Container Creation](https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_potentially_overly_permissive_container_creation.toml)
- [Elastic: Potential Docker Escape via Nsenter](https://github.com/elastic/detection-rules/blob/main/rules/linux/privilege_escalation_docker_escape_via_nsenter.toml)
- [Elastic: Potential Privilege Escalation through Writable Docker Socket](https://github.com/elastic/detection-rules/blob/main/rules/linux/privilege_escalation_writable_docker_socket.toml)
- [SigmaHQ: Docker Container Discovery Via Dockerenv Listing](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_dockerenv_recon.yml)
- [Docker: Docker daemon attack surface](https://docs.docker.com/engine/security/#docker-daemon-attack-surface)
- [Prometheus: node exporter in Docker](https://github.com/prometheus/node_exporter#docker)
- [Microsoft: Threat matrix for Kubernetes](https://www.microsoft.com/en-us/security/blog/2020/04/02/attack-matrix-kubernetes/)
- [GitHub advisory: runc container breakout through process.cwd and leaked fds](https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2024/01/GHSA-xr7r-f8xq-vfvv/GHSA-xr7r-f8xq-vfvv.json)
- [CVE Program: CVE-2022-0492, cgroup v1 release_agent](https://github.com/CVEProject/cvelistV5/blob/main/cves/2022/0xxx/CVE-2022-0492.json)
- [ATT&CK T1611: Escape to Host](https://attack.mitre.org/techniques/T1611/)
- [Datadog Security Labs: Escaping containers using the Dirty Pipe vulnerability](https://securitylabs.datadoghq.com/articles/dirty-pipe-container-escape-poc/)
