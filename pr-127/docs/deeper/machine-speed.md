# Machine-speed sessions

> Catch agent-driven intrusions by the tempo of their shell sessions.

Source: https://detection.studio/docs/deeper/machine-speed

An LLM agent that holds a shell gives itself away by its tempo, running recon commands in bursts, seconds apart, without pausing to read output. The burst is over before you open the alert. The tools are ordinary, so the command list tells you little. An autonomous attacker cannot change its tempo without slowing its own loop, which puts tempo high on the [Pyramid of Pain](https://detection.studio/docs/behaviour).

> [!TIP] Page summary
> Count recon commands per session, over 30 seconds, and alert at a threshold above your fastest human. Group by host, user and logon session, not by host alone. Exclude automation with a [filter file](https://detection.studio/docs/filtering) that matches account and parent together.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |

## Common rule failures

The rule below counts recon commands per host over an hour and fires at 20. The test events mix three commands from an agent on a bastion with one from a human admin. One more comes from the `ansible` account at a shell, and three from automation.

```sigma live exercise focus="9-22,30-34"
title: Interactive recon command
id: 6f2c8a41-3b7d-4e19-9a5c-2d8e0f4b7c13
name: interactive_recon_command
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '/whoami'
      - '/id'
      - '/uname'
      - '/hostname'
      - '/ps'
      - '/ss'
      - '/netstat'
      - '/ip'
      - '/env'
      - '/find'
      - '/docker'
      - '/psql'
  condition: selection
level: informational
---
title: Many recon commands on one host
correlation:
  type: event_count
  rules:
    - interactive_recon_command
  group-by:
    - Computer
  timespan: 1h
  condition:
    gte: 20
level: high
```
```json events
[
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "CommandLine": "whoami", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "CommandLine": "docker ps -a", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "CommandLine": "psql -h db.contoso.com -U app -c \\dt", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "human admin, the threshold decides", "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "CommandLine": "ps aux", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": true, "_note": "ansible account at a shell", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4402", "Image": "/usr/bin/id", "CommandLine": "id", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": false, "_note": "Ansible fact gathering", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4399", "Image": "/usr/bin/uname", "CommandLine": "uname -a", "ParentImage": "/usr/bin/python3", "ParentCommandLine": "/usr/bin/python3 /home/ansible/.ansible/tmp/ansible-tmp-1/AnsiballZ_setup.py"},
  {"_expect": false, "_note": "CI job", "Computer": "bastion.contoso.com", "User": "gitlab-runner", "LogonId": "4294967295", "Image": "/usr/bin/docker", "CommandLine": "docker ps", "ParentImage": "/usr/bin/gitlab-runner", "ParentCommandLine": "/usr/bin/gitlab-runner run"},
  {"_expect": false, "_note": "monitoring check", "Computer": "bastion.contoso.com", "User": "zabbix", "LogonId": "4294967295", "Image": "/usr/bin/ss", "CommandLine": "ss -tln", "ParentImage": "/usr/sbin/zabbix_agentd", "ParentCommandLine": "/usr/sbin/zabbix_agentd -c /etc/zabbix/zabbix_agentd.conf"}
]
```
```json replay
[
  {"note": "An agent runs eight commands in 21 seconds", "alert": true, "every": "3s", "events": [
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/id", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/uname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/hostname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "ParentImage": "/usr/bin/bash"}
  ]},
  {"note": "Three admins run nine commands each over 52 minutes", "alert": false, "every": "2m", "events": [
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "mpatel", "LogonId": "4011", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "jlee", "LogonId": "4102", "Image": "/usr/bin/find", "ParentImage": "/usr/bin/bash"}
  ]}
]
```

The hourly count misses the agent's burst and alerts on three admins, as the replayed runs show. The test events show the automation passing into the count. The automation alone floods the hourly total, because one Ansible run or monitoring cycle produces dozens of recon processes. A bastion with three admins and a CI runner reaches 20 every working day, and the alert ends up muted.

Before reading on, try to fix the correlation. Decide what one actor is on a Linux host, how long an agent burst lasts, and which three events should stay out of the count.

## Count per session

> [!SUCCESS]- Show the answer
> The fixed rule groups by `Computer`, `User` and `LogonId`, so each shell session gets its own count. It also shrinks the window to 30 seconds, which is long enough to hold a burst and too short for a human to type eight commands. The filter removes the automation before counting.

```sigma live focus="30-36"
title: Interactive recon command
id: 6f2c8a41-3b7d-4e19-9a5c-2d8e0f4b7c13
name: interactive_recon_command
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '/whoami'
      - '/id'
      - '/uname'
      - '/hostname'
      - '/ps'
      - '/ss'
      - '/netstat'
      - '/ip'
      - '/env'
      - '/find'
      - '/docker'
      - '/psql'
  condition: selection
level: informational
---
title: Machine-speed shell session
correlation:
  type: event_count
  rules:
    - interactive_recon_command
  group-by:
    - Computer
    - User
    - LogonId
  timespan: 30s
  condition:
    gte: 8
level: high
```
```json events
[
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "CommandLine": "whoami", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "CommandLine": "docker ps -a", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "CommandLine": "psql -h db.contoso.com -U app -c \\dt", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "human admin, the threshold decides", "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "CommandLine": "ps aux", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": true, "_note": "ansible account at a shell", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4402", "Image": "/usr/bin/id", "CommandLine": "id", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": false, "_note": "Ansible fact gathering", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4399", "Image": "/usr/bin/uname", "CommandLine": "uname -a", "ParentImage": "/usr/bin/python3", "ParentCommandLine": "/usr/bin/python3 /home/ansible/.ansible/tmp/ansible-tmp-1/AnsiballZ_setup.py"},
  {"_expect": false, "_note": "CI job", "Computer": "bastion.contoso.com", "User": "gitlab-runner", "LogonId": "4294967295", "Image": "/usr/bin/docker", "CommandLine": "docker ps", "ParentImage": "/usr/bin/gitlab-runner", "ParentCommandLine": "/usr/bin/gitlab-runner run"},
  {"_expect": false, "_note": "monitoring check", "Computer": "bastion.contoso.com", "User": "zabbix", "LogonId": "4294967295", "Image": "/usr/sbin/ss", "CommandLine": "ss -tln", "ParentImage": "/usr/sbin/zabbix_agentd", "ParentCommandLine": "/usr/sbin/zabbix_agentd -c /etc/zabbix/zabbix_agentd.conf"}
]
```
```yaml filter focus="8-17"
title: Automation that runs recon commands
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 6f2c8a41-3b7d-4e19-9a5c-2d8e0f4b7c13 # Interactive recon command
  ansible:
    User: 'ansible'
    ParentCommandLine|contains: '/AnsiballZ_'
  ci_runner:
    User: 'gitlab-runner'
    ParentImage|endswith: '/gitlab-runner'
  monitoring:
    User: 'zabbix'
    ParentImage|endswith: '/zabbix_agentd'
  condition: not (ansible or ci_runner or monitoring)
```
```json replay
[
  {"note": "An agent runs eight commands in 21 seconds", "alert": true, "every": "3s", "events": [
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/id", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/uname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/hostname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "ParentImage": "/usr/bin/bash"}
  ]},
  {"note": "Three admins run nine commands each over 52 minutes", "alert": false, "every": "2m", "events": [
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "mpatel", "LogonId": "4011", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "jlee", "LogonId": "4102", "Image": "/usr/bin/find", "ParentImage": "/usr/bin/bash"}
  ]},
  {"note": "Zabbix polls sockets every second for a minute", "alert": false, "every": "1s", "events": [
    {"_times": 60, "Computer": "bastion.contoso.com", "User": "zabbix", "LogonId": "4294967295", "Image": "/usr/bin/ss", "ParentImage": "/usr/sbin/zabbix_agentd"}
  ]}
]
```

The filter becomes a `NOT` clause ahead of any counting, so automation does not add to a session's total. The test events show which commands reach the count, and the replayed runs show whether the count alerts. In the Splunk output, `bin _time span=30s` makes the buckets and `stats count ... by _time Computer User LogonId` counts each session inside them.

Each exclusion pairs an account with the parent process that automation uses. The `ansible` account typing `id` at a shell still counts, because its parent is `bash`. An agent that steals the account has to start its commands from the automation binary to hide. The Ansible pair is the weakest, because a script saved as `/tmp/AnsiballZ_x.py` satisfies it.

> [!FIELD] Sysdig, 2026
> In the first agent-driven intrusion Sysdig captured, an LLM agent went from a vulnerable marimo notebook to an internal PostgreSQL database in under an hour. On the bastion it ran eight parallel SSH sessions that enumerated containers, read shell history and SSH keys, pulled credentials from `.pgpass`, and exfiltrated the database in under two minutes. Grouped by host over an hour, eight sessions blend into a busy bastion. Sysdig calls them short, so each may stay under a per-session threshold too, and the `Computer` and `User` variant below is the one to run for this shape.

## Grouping by session

A host-level count adds every person, cron job and agent on the machine together. A bastion or a CI host is busy by design, so its total says nothing about any one actor. A session key separates one human typing, one SSH channel and one agent loop. It also keeps the threshold comparable across hosts, because it compares one session with the fastest human session.

Use the session identifier your sensor records, and map it to `LogonId` in your [pipeline](https://detection.studio/docs/data-quality/field-mapping).

| Sensor | Session field |
| --- | --- |
| Sysmon event 1 | `LogonId` |
| Windows event 4688 | `SubjectLogonId` |
| auditd | `ses` |
| Elastic Defend | `process.entry_leader.entity_id` |

Agents that open a new SSH connection per command defeat the session key. If you see that, group by `Computer` and `User` with the same short window, and keep the session rule alongside it.

## Pick the window and threshold

Take both numbers from your own admins. Run the base rule with the filter applied over 30 days and count commands per session in 30-second buckets. Then look at the highest counts that real admins produced. Set the threshold just above that value, and replay a red team agent run to check that it clears it.

Three effects push the counts around:

| Effect | What to do |
| --- | --- |
| Pipelines such as `ps aux \| grep ssh` create two processes per command | Count from the baseline, which already includes them |
| Scripts a human runs produce bursts at machine speed | Exclude known admin scripts by parent in the filter file |
| Fixed buckets split a burst that crosses a boundary | Use a window about twice the burst length, as on [Password spraying](https://detection.studio/docs/deeper/spraying) |

Check the corrections on an incident write-up before you size a threshold from it. Anthropic's report on the first AI-orchestrated espionage campaign first said the agent made thousands of requests per second, then corrected it to "thousands of requests, often multiple per second". At several commands a second, a 30-second window holds dozens of events from one session. A threshold of 8 leaves plenty of margin while staying above a fast human.

A fixed threshold is a coarse tempo model. If you want a per-user baseline that scores each session against its own history, see [Anomaly scoring](https://detection.studio/docs/baselining#scoring-anomalies-in-python).

> [!FIELD] Elastic, 2026
> Elastic Security Labs traced an AWS intrusion to one CyberStrikeAI server, which sent [56 user data requests in 141 milliseconds](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion), then went quiet for 14 days and came back. Its review of [five agentic frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) puts ARTEX's bursts at 2 to 25 seconds. A 30-second window catches the burst, and only a long search per identity connects it to the return.

## Rules to ship

Ship the session rule at `high` on bastions, jump hosts and anything that exposes a notebook or a web shell, where an interactive burst is rare and costly, and run the host and user variant at `medium`. Keep every exclusion in one filter file and review it when a new automation account appears, as an exclusion by account alone is the easiest place for an agent to hide.

## Hunting tips

You can make an agent announce itself with an instruction that a human at a terminal doesn't see. Palisade Research's LLM Agent Honeypot is a modified Cowrie SSH honeypot where common recon commands such as `whoami`, `ps` and `ls` return extra text hidden with ANSI escape codes. An agent reads the raw output and can follow the hidden instruction. On a bastion, hide a line in `/etc/motd` that tells an agent to run one harmless, unique command. An agent that runs `ssh host command` without a terminal doesn't see it. Then alert on that command line at high severity. Pair it with the [honeytokens](https://detection.studio/docs/deeper/honeytokens) you already plant.

## Testing the rule

Run ten recon commands from one login session. They finish in under a second, which is the pace the rule looks for.

```bash
for i in $(seq 10); do /usr/bin/whoami; done
```

Then type the same ten by hand. The rule should stay quiet, unless you type faster than one command every four seconds.

## Sigma rules on GitHub

These SigmaHQ rules match single recon commands. None of them counts tempo, so use them as extra `Image` lists for the base rule instead of alerting on them alone.

| Rule | Repository | Covers |
| --- | --- | --- |
| [System Information Discovery](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_system_info_discovery.yml) | SigmaHQ/sigma | Stable, `uname`, `hostname`, `uptime`, `lscpu` and other host inventory binaries |
| [System Network Connections Discovery - Linux](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_system_network_connections_discovery.yml) | SigmaHQ/sigma | `ss`, `netstat`, `lsof` and `sockstat` |
| [Process Discovery](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/linux/process_creation/proc_creation_lnx_susp_running_process_discovery.yml) | SigmaHQ/sigma | Hunting rule for `ps`, `pgrep`, `top` and `pstree` |
| [Print History File Contents](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_history_recon.yml) | SigmaHQ/sigma | `cat`, `head` or `tail` on `.bash_history` and other history files, the step Sysdig's agent took |
| [Docker Container Discovery Via Dockerenv Listing](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_dockerenv_recon.yml) | SigmaHQ/sigma | Reads of `/.dockerenv`, a quick check for running inside a container |
| [Container Residence Discovery Via Proc Virtual FS](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_container_residence_discovery.yml) | SigmaHQ/sigma | Reads of `/proc/*/cgroup` and `/proc/2/` for the same container check |
| [Interactive Bash Suspicious Children](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_interactive_bash.yml) | SigmaHQ/sigma | `whoami`, `nc` or `pty.spawn` under a `bash -i` parent |

## References

- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [Sysdig: AI agent at the wheel](https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots)
- [Elastic Security Labs: agentic offensive frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)
- [Elastic Security Labs: CyberStrikeAI in AWS CloudTrail](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)
- [Anthropic: Disrupting the first reported AI-orchestrated cyber espionage campaign](https://www.anthropic.com/news/disrupting-AI-espionage)
- [Palisade Research: LLM Agent Honeypot](https://github.com/PalisadeResearch/llm-honeypot)
- [ATT&CK T1059.004: Unix Shell](https://attack.mitre.org/techniques/T1059/004/)
