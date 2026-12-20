---
icon: cloud
title: Container escapes
description: Catch privileged containers, host mounts, nsenter into PID 1 and direct calls to docker.sock from the host's process events.
badges: ["process_creation", "T1611", "T1610", "filters"]
attack: ["T1611", "T1610"]
---

> [!TIP] Do this
> 1. Alert on `docker`, `podman` and `nerdctl` runs that ask for `--privileged`, `--pid=host`, `SYS_ADMIN` or a bind mount of `/`.
> 2. Add `nsenter` into PID 1 and `curl --unix-socket` against `docker.sock`, which reach the same result without the Docker CLI.
> 3. Exclude your monitoring agents in a [filter file](/docs/pipelines/filters) by image name and parent together, and treat a match from an interactive shell as high.

## From container root to host root

A container shares the host's kernel, so the boundary is a set of namespaces, capabilities and seccomp filters that one flag can switch off. An attacker who reaches a container with the Docker socket mounted, or a user in the `docker` group, doesn't need a kernel exploit. `docker run --privileged -v /:/host -it alpine chroot /host` gives a root shell on the host's filesystem, and `docker run --privileged --pid=host -it alpine nsenter -t 1 -m -u -i -n sh` puts them in every namespace of the host's init process.

All of these run as ordinary processes on the host kernel, so Sysmon for Linux, auditd and Elastic Defend on the host record them, including the `nsenter` that runs inside the new container. That makes host process creation the right source, and it's the same source for every runtime, while Docker's own daemon log changes format between versions and is often not collected.

## Common rule failures

The rule below follows Elastic's [Privileged Docker Container Creation](https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_potentially_overly_permissive_container_creation.toml), which matches `docker run` with `--privileged`. SigmaHQ has no Linux rule for container escapes, only discovery rules such as [Docker Container Discovery Via Dockerenv Listing](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_dockerenv_recon.yml).

```sigma live exercise targets="splunk,esql,kusto@microsoft_xdr" focus="6-11"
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

Four of the five escapes get through, because the rule names one flag and one binary. Before reading on, try to list every flag that gives a container the host, then add the two paths that skip the Docker CLI.

## How to fix it

The fixed rule takes any of the three container CLIs with any flag that hands over the host: privilege, the host PID namespace, the `SYS_ADMIN` capability or a bind mount of `/`. Matching `run` is unnecessary, because these flags mean the same thing on `docker create`. Two more selections catch `nsenter` targeting PID 1, which is the host's init when the container shares the host PID namespace, and `curl` speaking to the Docker API over its socket.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="7-44"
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
  {"_expect": true, "_note": "Rootful podman with the same flags", "Image": "/usr/bin/podman", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "podman run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "From inside a container with docker.sock mounted, no Docker CLI needed", "Image": "/usr/bin/curl", "ParentImage": "/bin/sh", "User": "root", "CommandLine": "curl -s --unix-socket /var/run/docker.sock -X POST http://localhost/containers/create -H Content-Type:application/json -d @/tmp/c.json"},
  {"_expect": true, "_note": "All capabilities, no AppArmor profile and the host disk as a device", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --cap-add=ALL --security-opt apparmor=unconfined --device /dev/sda1 -it alpine sh"},
  {"_expect": true, "_note": "A container gets the Docker socket, so it can start a privileged sibling", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run -v /var/run/docker.sock:/var/run/docker.sock -it docker:27-cli sh"},
  {"_expect": false, "_note": "A developer runs nginx on a published port", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "alice", "CommandLine": "docker run --rm -p 8080:80 nginx:1.27"},
  {"_expect": false, "_note": "An administrator enters a container's network namespace to debug it", "Image": "/usr/bin/nsenter", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "nsenter -t 48213 -n ss -tlnp"},
  {"_expect": false, "_note": "systemd starts the Prometheus node exporter, which needs the host's view", "Image": "/usr/bin/docker", "ParentImage": "/usr/lib/systemd/systemd", "User": "root", "CommandLine": "docker run -d --net=host --pid=host -v /:/host:ro,rslave quay.io/prometheus/node-exporter:latest --path.rootfs=/host"},
  {"_expect": true, "_note": "An attacker borrows the node exporter image for a writable host mount", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --pid=host -v /:/host -it --entrypoint sh quay.io/prometheus/node-exporter:latest"}
]
```
```yaml filter focus="8-11"
title: Node exporter started by systemd
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 3f8c1a62-9d4e-4b70-a5e3-1c7b2d9e6f84 # Container started with access to the host
  selection:
    ParentImage: '/usr/lib/systemd/systemd'
    CommandLine|contains: 'quay.io/prometheus/node-exporter'
  condition: not selection
```

The filter needs both the image name and systemd as the parent. Writing a systemd unit takes root on the host, and an attacker with root on the host has nothing left to escape from, so the parent check is what makes the image name safe to trust. The last event shows why the image name alone wouldn't do.

The new flags each hand the container a piece of the host. `--cap-add=ALL` grants every capability that `--privileged` would, `apparmor=unconfined` and `seccomp=unconfined` remove the two profiles that block most escapes, `--device` exposes a host disk the container can mount, and a bind mount of `docker.sock` lets the container ask the daemon for a privileged sibling. Docker Compose files set the same options as keys, such as `privileged: true` or `cap_add: [ALL]`, and `docker compose up` passes them to the daemon over the API, so none of them appear on a command line. On hosts that run Compose, collect the daemon's events or scan the Compose files in the repository instead.

## Severity and the gaps

This rule belongs at high, raised to critical when the parent is an interactive shell under a non-root user, because that's a `docker` group member turning group membership into root, which Docker's documentation warns grants root-level privileges. CI runners that start `docker:dind` with `--privileged` belong in the filter file by their runner binary as the parent. Filtering them by user would also hide a compromised job, which runs as that same user.

The rule can't see a container created through the API by a program other than `curl`, such as a Python script using the Docker SDK. For that, watch `/var/run/docker.sock` connections from processes other than the Docker CLI and your orchestrator, or collect the Docker daemon's events. On Kubernetes, privileged pods and `hostPath` mounts of `/` show up in the API server's audit log, the source [Kubernetes exec](/docs/deeper/kubernetes-exec) builds on, which is a better place to catch them than the node.

## Escapes without a flag

Two runtime bugs give the same result as `--privileged` with a command line that looks clean. The record for [CVE-2022-0492](https://github.com/CVEProject/cvelistV5/blob/main/cves/2022/0xxx/CVE-2022-0492.json) describes a kernel flaw in which the cgroup v1 `release_agent` feature could be used to escalate privileges and bypass namespace isolation. Any write to a `release_agent` file from a process in a container is worth an alert, as nothing in an ordinary workload writes it, so add the path to the file monitoring you run on container hosts.

The advisory for [CVE-2024-21626](https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2024/01/GHSA-xr7r-f8xq-vfvv/GHSA-xr7r-f8xq-vfvv.json) describes a file descriptor that runc 1.1.11 and earlier leaked into the container, so a working directory of `/proc/self/fd/7/` pointed into the host's filesystem. The number can change, and a malicious image can hide the path behind an innocent-looking symlink. Add `-w /proc/self/fd/` and `--workdir=/proc/self/fd/` to the flag list for the cheap case, and check your hosts' runc version against the fix in 1.1.12 for the image case, which no command line shows.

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
- [Sysdig: Detecting 'Leaky Vessels' Exploitation in Docker and Kubernetes](https://sysdig.com/blog/exploitation-in-docker-and-kubernetes)
- [Datadog Security Labs: Escaping containers using the Dirty Pipe vulnerability](https://securitylabs.datadoghq.com/articles/dirty-pipe-container-escape-poc/)
- [Snyk: Leaky Vessels, Docker and runc container breakout vulnerabilities](https://snyk.io/blog/leaky-vessels-docker-runc-container-breakout-vulnerabilities)
- [Palo Alto Networks: Container Escape, New Vulnerabilities Affecting Docker and RunC](https://paloaltonetworks.com/blog/cloud-security/leaky-vessels-vulnerabilities-container-escape)
