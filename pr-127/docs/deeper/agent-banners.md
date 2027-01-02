# Agent output banners

> Catch LLM agents by the labels they echo around command output, and count them per host.

Source: https://detection.studio/docs/deeper/agent-banners

> [!TIP] Page summary
> - Match labelled `echo` banners chained to another command:
>   ```yaml
>   CommandLine|re: 'echo ['"]?(===|---)[A-Z][A-Z0-9_]*(===|---)['"]? *(;|&&|\|\|)'
>   ```
> - Match numbered task identifiers such as `i39350_secrets` with a second `re` selection.
> - Exclude your CI runner with a [filter file](https://detection.studio/docs/filtering) on user and parent image together, then count matches per host with an `event_count` correlation.
>
> Treat a hit as a session marker. Pair it with the [machine-speed](https://detection.studio/docs/deeper/machine-speed) and [weak-signals](https://detection.studio/docs/correlation#chaining-weak-signals) rules, which survive a change of prompt.

LLM agents label their own shell output, because the framework has to parse what comes back. It wraps each step: `echo '===SQL_CTX==='`, the command, then `echo '===END==='`. Some also stamp working files with a numbered task identifier such as `i39350_secrets`. Humans rarely type either, and admin scripts rarely chain them in one command line.

Task identifiers and echo banners tied thousands of behaviour alerts to four suspected agentic sessions in Elastic Security Labs' [36 hours, no isolation](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection). The affected hosts raised more than 15,000 alerts, and an ES|QL rule with thresholds caught the sessions. This page builds the same idea as a portable Sigma rule on Linux `process_creation`.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |

## Matching the separator

Agents often join commands with a printed separator, so the first rule to try matches that string. The test events hold three agent commands and five ordinary ones, including a CI job that prints a section header, a `grep` for merge-conflict markers and a script whose name starts with `i18n`.

```sigma live exercise focus="7-9"
title: Agent output banners (broken)
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: '==='
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "agent banner", "User": "www-data", "ParentImage": "/usr/sbin/apache2", "CommandLine": "bash -c \"echo '===SQL_CTX==='; mysql -N -e 'select user,host from mysql.user'; echo '===END==='\""},
  {"_expect": true, "_note": "agent task id", "User": "www-data", "ParentImage": "/usr/bin/bash", "CommandLine": "mkdir -p /tmp/i39350_secrets && cp /var/www/.env /tmp/i39350_secrets/"},
  {"_expect": true, "_note": "dash banner", "User": "ubuntu", "ParentImage": "/usr/bin/python3", "CommandLine": "sh -c 'echo ---ENV---; env; echo ---NET---; ip -4 addr'"},
  {"_expect": false, "_note": "CI header", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c 'echo \"=== Running tests ===\"; make test'"},
  {"_expect": false, "_note": "CI banner", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c \"echo '===BUILD==='; make all\""},
  {"_expect": false, "_note": "merge markers", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "grep -rn '=======' src/"},
  {"_expect": false, "_note": "i18n script", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "python3 /opt/app/i18n_extract.py --out build/"},
  {"_expect": false, "_note": "plain separator", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "awk 'BEGIN{print \"---\"}'"}
]
```

The rule fires on every build log and conflict search, and it misses the task identifier and the dash banner. Before reading on, try to fix it in the editor. Describe the banner's shape with `re` instead of its characters, add a selection for the task identifier, and decide how to handle the CI runner that echoes `===BUILD===` for its own log parser.

## How to fix it

> [!SUCCESS]- Show the answer
> Match a flush, upper-case label chained to another command, three properties that separate an agent banner from a build header. The label touches the fences, so `=== Running tests ===` with its spaces fails. An upper-case token is the way a framework names a slot. The chain uses `;`, `&&` or `||`, as the agent sends the whole step in one shell call. Bare `---` lines appear in too many scripts to be worth matching alone.
>
> Task identifiers carry four to seven digits and sometimes a suffix, by Elastic's count. The first regex needs a suffix, and a space, slash, quote or equals sign before the `i`. That keeps out `i18n_extract`, `/api20250_v2` and `mkdtemp` names such as `apt-dpkg-install-i9939n`. The second takes a bare number under a scratch folder only.
>
> The CI runner is a harder case, because it prints `===BUILD===` exactly the way an agent would. The [filter file](https://detection.studio/docs/filtering) excludes it only when the user is `gitlab-runner` and the parent is the runner binary. An attacker who steals the runner account and drives a shell through `su` or SSH has a different parent. That session still alerts.

```sigma live focus="8-14,17-28"
title: Agent output banners on the command line
id: 6f2c9a41-8d3e-4b7a-9c15-2e4d7a8b9c01
name: agent_output_banner
logsource:
  product: linux
  category: process_creation
detection:
  selection_banner:
    CommandLine|re: 'echo [''"]?(===|---)[A-Z][A-Z0-9_]*(===|---)[''"]? *(;|&&|\|\|)'
  selection_task_id:
    CommandLine|re:
      - '(^|[ /"=])i[0-9]{4,7}_?[a-z]+'
      - '(/tmp|/dev/shm)/i[0-9]{4,7}([^0-9A-Za-z]|$)'
  condition: 1 of selection_*
level: medium
---
title: Agent session on one host
correlation:
  type: event_count
  rules:
    - agent_output_banner
  group-by:
    - Computer
  timespan: 10m
  condition:
    gte: 5
level: high
```
```json events
[
  {"_expect": true, "_note": "agent banner", "User": "www-data", "ParentImage": "/usr/sbin/apache2", "CommandLine": "bash -c \"echo '===SQL_CTX==='; mysql -N -e 'select user,host from mysql.user'; echo '===END==='\""},
  {"_expect": true, "_note": "agent task id", "User": "www-data", "ParentImage": "/usr/bin/bash", "CommandLine": "mkdir -p /tmp/i39350_secrets && cp /var/www/.env /tmp/i39350_secrets/"},
  {"_expect": true, "_note": "bare task id", "User": "www-data", "ParentImage": "/usr/bin/bash", "CommandLine": "ls -la /tmp/i21481/"},
  {"_expect": false, "_note": "mkdtemp name", "User": "root", "ParentImage": "/usr/bin/apt-get", "CommandLine": "rm -rf /tmp/apt-dpkg-install-i9939n"},
  {"_expect": true, "_note": "dash banner", "User": "ubuntu", "ParentImage": "/usr/bin/python3", "CommandLine": "sh -c 'echo ---ENV---; env; echo ---NET---; ip -4 addr'"},
  {"_expect": false, "_note": "CI header", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c 'echo \"=== Running tests ===\"; make test'"},
  {"_expect": false, "_note": "CI banner", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c \"echo '===BUILD==='; make all\""},
  {"_expect": true, "_note": "stolen runner", "User": "gitlab-runner", "ParentImage": "/usr/bin/su", "CommandLine": "bash -c \"echo '===CREDS==='; cat ~/.ssh/id_ed25519; echo '===END==='\""},
  {"_expect": false, "_note": "merge markers", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "grep -rn '=======' src/"},
  {"_expect": false, "_note": "i18n script", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "python3 /opt/app/i18n_extract.py --out build/"},
  {"_expect": false, "_note": "plain separator", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "awk 'BEGIN{print \"---\"}'"}
]
```
```yaml filter focus="8-10"
title: GitLab runner build banners
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 6f2c9a41-8d3e-4b7a-9c15-2e4d7a8b9c01 # Agent output banners on the command line
  selection:
    User: 'gitlab-runner'
    ParentImage: '/usr/bin/gitlab-runner'
  condition: not selection
```
```json replay
[
  {"note": "An agent echoes five banners in two minutes", "alert": true, "every": "30s", "events": [
    {"_times": 5, "Computer": "web01.contoso.com", "User": "www-data", "ParentImage": "/usr/sbin/apache2", "CommandLine": "bash -c \"echo '===STEP_{n}==='; id; echo '===END==='\""}
  ]},
  {"note": "A build echoes twenty banners from the GitLab runner", "alert": false, "every": "5s", "events": [
    {"_times": 20, "Computer": "web01.contoso.com", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c \"echo '===BUILD==='; make all\""}
  ]},
  {"note": "An admin echoes one banner", "alert": false, "every": "1s", "events": [
    {"Computer": "web01.contoso.com", "User": "alice", "ParentImage": "/usr/bin/bash", "CommandLine": "bash -c \"echo '===DISK==='; df -h\""}
  ]}
]
```

Five banners in ten minutes is a loop, while a single one can be a curious admin. Keep the base rule at `medium` so single hits still reach triage.

The regexes use literal spaces and explicit character classes so that they keep one meaning in every backend's regex engine. Compare the outputs: Splunk extracts each pattern with `rex`, and ES|QL wraps each in `.*` for `rlike`, which matches the whole value.

> [!WARNING] Case matters here
> `re` is case-sensitive unless you add `|i`. Leave it off. The upper-case label is part of what makes the shape rare, and `|i` lets `===build===` and every lower-case log header back in.

## Place on the Pyramid of Pain

A banner is cheap for the attacker to change, which makes it a level 2 observable on the [Summiting the Pyramid](https://detection.studio/docs/behaviour#scoring-rules) scale. It is an implementation detail of their own tooling, and a new one costs one line in a system prompt or framework template. Elastic saw this happen within a single intrusion: one command loop had dropped its label six hours after the peak hour.

The banner rule still belongs in your rule set, because one regex can cover more than one intrusion. Elastic found the same identifier pattern across several hosts and environments. And when a banner does match, it ties scattered alerts on many hosts into one session. That turns dozens of medium findings into one incident.

Ship it at `medium` rather than as an automatic containment trigger on its own, and feed it into a [weak-signals](https://detection.studio/docs/correlation#chaining-weak-signals) correlation next to tempo from [machine speed](https://detection.studio/docs/deeper/machine-speed). Together they cover the attacker who changes one but not the other. When you find a new banner in an incident, add its label shape to the regex and record the date, and expect it to age out.

## Hunting tips

When the banner rule fires, pull authentication failures from the same host and window, and check them for [guessed account names](https://detection.studio/docs/deeper/hallucinations#logons-for-made-up-accounts). Anthropic's report on the [first AI-orchestrated espionage campaign](https://www.anthropic.com/news/disrupting-AI-espionage) it disrupted says the agent made thousands of requests, often several per second, and occasionally hallucinated credentials.

Cloud keys on the banner host need the per-identity count from [group by identity](https://detection.studio/docs/deeper/identity-grouping). Google's [GTIG AI Threat Tracker](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) from November 2026 lists one credential reused from many IP addresses that share a user agent as an LLMJacking sign. It also says these frameworks trade stealth for velocity and rely on recognizable identifiers, and names CyberStrikeAI, HexStrike AI and PentAGI among them.

Some agents name themselves in CloudTrail. Datadog found Cognito `SignUp` calls with the user agent `Mozilla/5.0 ARTeX` in its [ARTEX hunt](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/), mixed with calls from the same activity that used `curl` or a browser string. Treat the user agent as a first pivot to the source address.

## Testing the rule

Print five banners from separate shells. That reaches the correlation's threshold on one host.

```bash
for i in 1 2 3 4 5; do bash -c 'echo "===SIGMA_TEST==="; id'; done
```

## Sigma rules on GitHub

Public Sigma rules cover the commands an agent sends inside its banners, and the repositories searched for this table hold none for the banners themselves. The rules below make good companions in a [weak-signals](https://detection.studio/docs/correlation#chaining-weak-signals) correlation.

| Rule | Repository | Covers |
| --- | --- | --- |
| [Suspicious Web Server Child Process - Linux](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_webserver_child_process.yml) | SigmaHQ/sigma | Recon binaries such as `whoami` and `ip` started by a web server, the foothold in the first test event |
| [Print History File Contents](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_history_recon.yml) | SigmaHQ/sigma | `cat`, `head` or `tail` on shell history files, a common first read for an agent |
| [Container Residence Discovery Via Proc Virtual FS](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_container_residence_discovery.yml) | SigmaHQ/sigma | Reads of `/proc/*/cgroup` and `/proc/2/` to check for a container |
| [Linux Recon Indicators](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_susp_recon_indicators.yml) | SigmaHQ/sigma | `find` for SUID binaries and `.htpasswd` files |

## References

- [Elastic Security Labs: 36 hours, no isolation](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)
- [Sigma specification: modifiers](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [ATT&CK T1059.004: Unix Shell](https://attack.mitre.org/techniques/T1059/004/)
- [Anthropic: Disrupting the first reported AI-orchestrated cyber espionage campaign](https://www.anthropic.com/news/disrupting-AI-espionage)
- [Google Threat Intelligence: Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)
- [Datadog Security Labs: On the hunt for ARTEX, understanding agentic attacks in AWS environments](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/)
