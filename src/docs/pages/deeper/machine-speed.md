---
icon: clock
title: Machine-speed sessions
description: Catch agent-driven intrusions by the tempo of their shell sessions.
badges: ["event_count", "group-by", "timespan", "filters"]
attack: ["T1059.004"]
---

An LLM agent that holds a shell does not pause to read output. It runs recon commands in bursts, seconds apart, and the burst is over before you open the alert. The tools are ordinary, so the command list tells you little. The tempo is the part an autonomous attacker cannot change without slowing its own loop, which puts it high on the [Pyramid of Pain](/docs/principles/behaviour).

> [!TIP] Do this
> Count recon commands per session, over 30 seconds, and alert at a threshold above your fastest human. Group by host, user and logon session, not by host alone. Exclude automation with a [filter file](/docs/pipelines/filters) that matches account and parent together.

## Common rule failures

The rule below is the version you'd probably write first. It counts recon commands per host over an hour and fires at 20. The test events are a mix: three commands from an agent on a bastion, one from a human admin, one from the `ansible` account at a shell, and three from automation.

```sigma live exercise targets="splunk,esql" focus="9-22,30-34"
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

The bar shows the automation passing into the count. That alone floods the hourly total, because one Ansible run or monitoring cycle produces dozens of recon processes. A bastion with three admins and a CI runner reaches 20 every working day, so you'd end up muting the alert.

Before reading on, try to fix the correlation. Decide what one actor is on a Linux host, how long an agent burst lasts, and which three events should stay out of the count.

## Count per session

The fixed rule changes three things. It groups by `Computer`, `User` and `LogonId`, so each shell session gets its own count. It shrinks the window to 30 seconds, which is long enough to hold a burst and too short for a human to type eight commands. The filter removes the automation before counting.

```sigma live targets="splunk,esql" focus="30-36"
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

The events test which commands reach the count, and the filter shows up as a `NOT` clause before any counting. The threshold is applied by the converted query, because the evaluator does not run correlation thresholds, as on [Password spraying](/docs/deeper/spraying). In the Splunk output, `bin _time span=30s` makes the buckets and `stats count ... by _time Computer User LogonId` counts each session inside them.

Each exclusion pairs an account with the parent process that automation uses. The `ansible` account typing `id` at a shell still counts, because its parent is `bash`. An agent that steals the account has to run through the real automation binary to hide, which costs it far more than the burst gains.

> [!FIELD] Sysdig, 2026
> In the first agent-driven intrusion Sysdig captured, an LLM agent went from a vulnerable marimo notebook to an internal PostgreSQL database in under an hour. On the bastion it ran eight parallel SSH sessions that enumerated containers, read shell history and SSH keys, pulled credentials from `.pgpass`, and exfiltrated the database in under two minutes. Grouped by host over an hour, eight sessions blend into a busy bastion. Grouped by session over 30 seconds, each one stands out.

## Grouping by session

A host-level count adds every person, cron job and agent on the machine together. A bastion or a CI host is busy by design, so its total says nothing about any one actor. A session key separates one human typing, one SSH channel and one agent loop. It also keeps the threshold comparable across hosts, because it compares one session with the fastest human session.

You should use the session identifier your sensor records, and map it to `LogonId` in your [pipeline](/docs/pipelines).

| Sensor | Session field |
| --- | --- |
| Sysmon event 1 | `LogonId` |
| Windows event 4688 | `SubjectLogonId` |
| auditd | `ses` |
| Elastic Defend | `process.entry_leader.entity_id` |

Agents that open a new SSH connection per command defeat the session key. If you see that, group by `Computer` and `User` with the same short window, and keep the session rule alongside it.

## Pick the window and threshold

It's best to take both numbers from your own admins. Run the base rule with the filter applied over 30 days, count commands per session in 30-second buckets, and look at the highest counts that real admins produced. Set the threshold just above that value, and replay a red team agent run to check that it clears it.

Three effects push the counts around:

| Effect | What to do |
| --- | --- |
| Pipelines such as `ps aux \| grep ssh` create two processes per command | Count from the baseline, which already includes them |
| Scripts a human runs produce bursts at machine speed | Exclude known admin scripts by parent in the filter file |
| Fixed buckets split a burst that crosses a boundary | Use a window about twice the burst length, as on [Password spraying](/docs/deeper/spraying) |

Check the corrections on an incident write-up before you size a threshold from it. Anthropic's report on the first AI-orchestrated espionage campaign first said the agent made thousands of requests per second, then corrected it to "thousands of requests, often multiple per second". At several commands a second, a 30-second window holds dozens of events from one session, so a threshold of 8 leaves plenty of margin while staying above a fast human.

A fixed threshold is a coarse tempo model. If you want a per-user baseline that scores each session against its own history, see [Anomaly scoring](/docs/operating-model/scoring#scoring-anomalies-in-python).

> [!FIELD] Elastic, 2026
> Elastic Security Labs traced an AI-assisted AWS intrusion to a CyberStrikeAI server and described agentic frameworks as keeping the usual tools while replacing the operator's thinking time with a planning loop. Within a burst, the loop issues steps seconds apart. The tools look like any red team's, so the tempo is the stable signal.

> [!FIELD] Google Threat Intelligence, 2026
> Google's [ARTEX and Friends](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) report describes long pauses between operational phases, with individual ARTEX execution sequences running in bursts of roughly 2 to 25 seconds. In one operation it counted 27 events in 23 seconds of active burst time while the framework probed AWS permissions.

## Rules to ship

You should ship the session rule at `high` on bastions, jump hosts and anything that exposes a notebook or a web shell, where an interactive burst is rare and costly. Run the host and user variant at `medium`. It's best to keep every exclusion in one filter file and review it when a new automation account appears, as an exclusion by account alone is the easiest place for an agent to hide.

## Hunting tips

You can make an agent announce itself. Palisade Research's LLM Agent Honeypot is a modified Cowrie SSH honeypot where common recon commands such as `whoami`, `ps` and `ls` return extra text hidden with ANSI escape codes. A human at a terminal doesn't see it, but an agent reads the raw output and can follow the hidden instruction. On a bastion you can hide a line in `/etc/motd` that tells an agent to run one harmless, unique command, then alert on that command line at high severity. Pair it with the [honeytokens](/docs/deeper/honeytokens) you already plant.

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
- [Sysdig: AI agent at the wheel](https://sysdig.com/blog/ai-agent-at-the-wheel/)
- [Elastic Security Labs: agentic offensive frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)
- [Elastic Security Labs: CyberStrikeAI in AWS CloudTrail](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)
- [Anthropic: Disrupting the first reported AI-orchestrated cyber espionage campaign](https://www.anthropic.com/news/disrupting-AI-espionage)
- [Palisade Research: LLM Agent Honeypot](https://github.com/PalisadeResearch/llm-honeypot)
- [ATT&CK T1059.004: Unix Shell](https://attack.mitre.org/techniques/T1059/004/)
- [Google Threat Intelligence: ARTEX and Friends, Enter Agentic Offensive Frameworks](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- [Datadog Security Labs: On the hunt for ARTEX, understanding agentic attacks in AWS environments](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/)
- [Sysdig: AI-assisted cloud intrusion achieves admin access in 8 minutes](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes)
- [arXiv: Say Shibboleth, fingerprinting LLMs behind agentic attacks](https://arxiv.org/pdf/2611.12386)
