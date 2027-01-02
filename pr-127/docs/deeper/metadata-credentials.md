# Instance metadata credentials

> Catch a shell or a web app pulling cloud role credentials from the metadata service.

Source: https://detection.studio/docs/deeper/metadata-credentials

A request to a cloud VM's metadata service can be part of a routine boot or an attempt to steal credentials. The VM uses that link-local service to fetch temporary credentials for its attached role. An attacker with a shell on the workload or an SSRF bug in its web app can make the same request.

The stolen keys usually work from any network until they expire. ATT&CK tracks this as [T1552.005 Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/).

> [!TIP] Page summary
> - On process logs, match the credential paths from the table below. SDKs and agents talk to `169.254.169.254` all day, and almost nothing legitimate puts a credential path on a command line.
> - Exclude the few real callers in a [filter file](https://detection.studio/docs/filtering) keyed on process and working directory.
> - On web server logs, match the address and its encodings in the query string.
> - Enforce IMDSv2 on AWS. It stops most SSRF, and it does nothing against a shell.

| Cloud | Credential request | Required header |
| --- | --- | --- |
| AWS | `GET /latest/meta-data/iam/security-credentials/<role>` | IMDSv2: `X-aws-ec2-metadata-token` |
| GCP | `GET /computeMetadata/v1/instance/service-accounts/default/token` | `Metadata-Flavor: Google` |
| Azure | `GET /metadata/identity/oauth2/token?resource=...` | `Metadata: true` |

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |
| [Web server access log](https://detection.studio/docs/sources/servers#web-server-access-log) | The server finishes a request, after the last byte of the response is sent or the connection drops | The access log with full query strings, from the server or the proxy in front of it |

## The naive rule

Start with a morning's activity across a fleet of web servers. See which requests you pick up if you match the metadata address alone.

```sigma live exercise focus="6-7"
title: Metadata service request
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: '169.254.169.254'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "AWS role keys", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "User": "www-data", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/web-prod"},
  {"_expect": true, "_note": "GCP token", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "curl -s -H Metadata-Flavor:Google http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"},
  {"_expect": true, "_note": "decimal address", "Image": "/usr/bin/wget", "ParentImage": "/usr/bin/bash", "User": "www-data", "CommandLine": "wget -qO- http://2852039166/latest/meta-data/iam/security-credentials/"},
  {"_expect": false, "_note": "boot script", "Image": "/usr/bin/curl", "ParentImage": "/var/lib/cloud/instance/scripts/part-001", "User": "root", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/instance-id"}
]
```

The address rule alerts on a boot script reading its instance ID and misses two credential thefts. GCP's metadata server is usually reached by name, and `2852039166` is `169.254.169.254` written as one decimal number, which curl and wget accept. Before reading on, try to change the rule so that all four events behave as expected.

## How to fix it

> [!SUCCESS]- Show the answer
> Match the credential path, which the attacker needs whatever hostname, address encoding or IPv6 form (`fd00:ec2::254`) carries it. The address is the wrong indicator. SDKs, the SSM agent and the guest agents all connect to it, so a rule on the address in [network connection](https://detection.studio/docs/deeper/egress) logs fires on healthy hosts all day. AWS accepts a dated version such as `/2016-04-19/` in place of `/latest/`, so the first string starts at `/meta-data/` to cover both.


```sigma live targets="splunk,esql,eql" focus="8-11"
title: Instance role credentials requested from a command line
id: 06c66f6d-4248-4abd-b540-9afea0e51d11
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - '/meta-data/iam/security-credentials'
      - '/computeMetadata/v1/instance/service-accounts/'
      - '/metadata/identity/oauth2/token'
  condition: selection
tags:
  - attack.credential-access
  - attack.t1552.005
level: high
```
```json events
[
  {"_expect": true, "_note": "AWS role keys", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "User": "www-data", "CurrentDirectory": "/var/www/html", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/web-prod"},
  {"_expect": true, "_note": "GCP token", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/sh", "User": "www-data", "CurrentDirectory": "/srv/app", "CommandLine": "curl -s -H Metadata-Flavor:Google http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"},
  {"_expect": true, "_note": "decimal address", "Image": "/usr/bin/wget", "ParentImage": "/usr/bin/bash", "User": "www-data", "CurrentDirectory": "/tmp", "CommandLine": "wget -qO- http://2852039166/latest/meta-data/iam/security-credentials/"},
  {"_expect": true, "_note": "dated metadata version", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "User": "www-data", "CurrentDirectory": "/tmp", "CommandLine": "curl -s http://169.254.169.254/2016-04-19/meta-data/iam/security-credentials/web-prod"},
  {"_expect": true, "_note": "Azure token from python", "Image": "/usr/bin/python3", "ParentImage": "/usr/bin/node", "User": "app", "CurrentDirectory": "/srv/app", "CommandLine": "python3 -c \"import urllib.request as u;print(u.urlopen(u.Request('http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/',headers={'Metadata':'true'})).read())\""},
  {"_expect": false, "_note": "boot script", "Image": "/usr/bin/curl", "ParentImage": "/var/lib/cloud/instance/scripts/part-001", "User": "root", "CurrentDirectory": "/", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/instance-id"},
  {"_expect": false, "_note": "SSM patching", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/sh", "User": "root", "CurrentDirectory": "/var/log/amazon/ssm/patch-baseline-operations", "CommandLine": "curl -s -H X-aws-ec2-metadata-token:AQAEAexample http://169.254.169.254/latest/meta-data/iam/security-credentials/"}
]
```
```yaml filter focus="6-12"
title: Contoso approved metadata callers
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 06c66f6d-4248-4abd-b540-9afea0e51d11 # Instance role credentials requested from a command line
  selection:
    CurrentDirectory: '/var/log/amazon/ssm/patch-baseline-operations'
    Image|endswith: '/curl'
    CommandLine|contains: 'X-aws-ec2-metadata-token'
  condition: not selection
```

The filter excludes the one real caller on these hosts, AWS Systems Manager patching, which shells out to curl from a fixed working directory with an IMDSv2 token. Elastic's [IMDS command line rule](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/credential_access_suspicious_instance_metadata_service_api_cli.toml) carries the same exception. Every field in the filter must match, so an attacker who copies the token header still has to run from that directory as curl.

In Defender, key the exclusion on the parent command line. Its process table has no working directory, and the Kusto backend rejects this filter.

Process logs record arguments after the shell expands them, so `p=iam; curl .../$p/...` still logs the full path.

A compiled implant that makes the request in-process leaves no command line, so for that case look for the role's keys used away from the instance in [CloudTrail](https://detection.studio/docs/coverage/telemetry#cloud-audit-logs), as the GuardDuty findings under [cloud-side tips](#cloud-side-tips) do.

> [!NOTE] Do not restrict the image
> Elastic limits its rule to shells, interpreters and binaries in writable paths. That list misses `busybox wget` renamed into `/usr/local/bin`, and the path is rare enough without it. Match the path from any process and let the filter carry the exceptions.

An IMDSv2 token request is a weaker tell. `curl -X PUT .../latest/api/token` on a command line means someone is setting up an IMDSv2 session by hand. Boot scripts do it too. Use it to hunt or to [raise a risk score](https://detection.studio/docs/correlation#risk-based-alerting), and keep the credential path as the alert.

> [!FIELD] Elastic detection rules, 2026
> Elastic ships a rule for [Bedrock AgentCore code interpreters](https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws_bedrock_agentcore/credential_access_bedrock_agentcore_code_interpreter_instance_metadata_credentials.toml) that flags submitted code containing `/latest/meta-data/iam` or `X-aws-ec2-metadata-token`, or output containing `AccessKeyId`. An AI agent with a code sandbox is one prompt away from this technique, and the same paths catch it.

## SSRF in web server logs

SSRF starts no process, so the evidence is in the access log when the attacker passes the metadata URL in the query string. The server makes the request, and a URL sent in a `POST` body reaches only application or WAF logs. Here the address works as the indicator. No legitimate client sends `169.254.169.254` to your web app, and the path is often URL-encoded.

```sigma live focus="6-11"
title: Metadata address in a web request
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - '169.254.169.254'
      - '2852039166'
      - '0xa9fea9fe'
      - 'metadata.google.internal'
      - 'fd00:ec2::254'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "plain", "cs-uri-stem": "/api/preview", "cs-uri-query": "url=http://169.254.169.254/latest/meta-data/iam/security-credentials/", "c-ip": "203.0.113.24"},
  {"_expect": true, "_note": "URL-encoded path", "cs-uri-stem": "/api/preview", "cs-uri-query": "url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2Fiam%2Fsecurity-credentials%2F", "c-ip": "203.0.113.24"},
  {"_expect": true, "_note": "hex address", "cs-uri-stem": "/api/fetch", "cs-uri-query": "src=http://0xa9fea9fe/computeMetadata/v1/", "c-ip": "198.51.100.9"},
  {"_expect": false, "_note": "normal preview", "cs-uri-stem": "/api/preview", "cs-uri-query": "url=https://www.example.com/blog", "c-ip": "192.0.2.15"}
]
```

A match in the web log tells you someone tried. To find out whether it worked, check the process logs if the application started a shell. If the keys were used elsewhere, look for that activity in the cloud logs.

The encodings in this example come from Elastic's [web server SSRF rule](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/credential_access_web_server_cloud_imds_ssrf_request.toml), which also lists octal and IPv4-mapped IPv6.

Don't limit the web log rule to status 200. Mandiant reproduced the Adminer SSRF (CVE-2021-21311) that UNC2903 used, and the [access log](https://cloud.google.com/blog/topics/threat-intelligence/cloud-metadata-abuse-unc2903) recorded a 302 redirect or a 403 although the attack had worked.

IMDSv2 blocks the classic SSRF, because the token needs a `PUT` and IMDSv2 rejects token requests carrying `X-Forwarded-For`, as [Hacking the Cloud](https://github.com/Hacking-the-Cloud/hackingthe.cloud/blob/main/content/aws/general-knowledge/intro_metadata_service.md) explains. Its default hop limit of 1 also keeps containers on bridge networking away from the service, though Amazon Linux 2023 images raise the limit to 2. It does nothing against an attacker who already runs code on the instance, so keep the process rule above.

An attacker often spends stolen instance credentials on something that lasts longer than the session token.

- [IAM user backdoors](https://detection.studio/docs/deeper/iam-persistence): New access keys and users created with the stolen credentials.
- [SSH authorized keys](https://detection.studio/docs/deeper/ssh-keys): Keys pushed through the metadata service and EC2 Instance Connect.

## Cloud-side tips

CloudTrail can show you which roles still fetch credentials over IMDSv1. Datadog Security Labs finds them by `userIdentity.sessionContext.ec2RoleDelivery`, which is set to `2.0` on a call made with credentials fetched over IMDSv2. Group your role sessions by that field before you enforce IMDSv2, and treat any other value from a role that should be on IMDSv2 as a lead to investigate.

GuardDuty catches instance credentials used from outside AWS or from another AWS account, with two gaps that Hacking the Cloud documents. The findings are `InstanceCredentialExfiltration.OutsideAWS` and `.InsideAWS`. Calls routed through VPC endpoints in the attacker's own account skipped the finding, which GuardDuty started closing in October 2024 for services that log network activity events. Credentials stolen from a second instance and used from the first instance in the same account don't trigger it at all, so keep the process rule for lateral moves inside one account.

SigmaHQ's IMDS rule below matches only sessions whose role name starts with `aws:`, which its description ties to the EC2 instance identity role. Keys from the instance profile role you attach, such as `web-prod`, fall outside it.

## Testing with Atomic Red Team

Run this [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) on a Linux EC2 instance that has a role. It asks for a token and then the role's credentials with `curl`, which the command line rule should catch. The credentials land in a file under `/tmp`, so run the cleanup.

```powershell
$guid = 'c9aa1ca4-04df-4623-adac-1f199ca5ce42'
Invoke-AtomicTest T1552.005 -TestGuids $guid
Invoke-AtomicTest T1552.005 -TestGuids $guid -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [AWS - Retrieve EC2 IAM Role Credentials via IMDSv2](https://detection.studio/labs/replay?test=T1552.005-3), 0:09 video | 2, up to high |

## Sigma rules on GitHub

Both public rules for this technique read CloudTrail.

| Rule | Repository | Covers |
| --- | --- | --- |
| [Malicious Usage Of IMDS Credentials Outside Of AWS Infrastructure](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_imds_malicious_usage.yml) | SigmaHQ/sigma | Calls by the instance identity role (`assumed-role/aws:`) outside SSM, not the attached role |
| [AWS ECS Task Definition That Queries The Credential Endpoint](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_ecs_task_definition_cred_endpoint_query.yml) | SigmaHQ/sigma | An ECS task whose command reads `$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, the container version of this technique |

## References

- [ATT&CK T1552.005: Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/)
- [Elastic: Suspicious IMDS API command line execution](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/credential_access_suspicious_instance_metadata_service_api_cli.toml)
- [Elastic: Web server cloud metadata SSRF request](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/credential_access_web_server_cloud_imds_ssrf_request.toml)
- [Elastic: Bedrock AgentCore code interpreter metadata credentials](https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws_bedrock_agentcore/credential_access_bedrock_agentcore_code_interpreter_instance_metadata_credentials.toml)
- [SigmaHQ: Malicious usage of IMDS credentials outside of AWS](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_imds_malicious_usage.yml)
- [Datadog Security Labs: From detection to enforcement, migrating from IMDSv1 to IMDSv2](https://securitylabs.datadoghq.com/articles/from_detection_to_enforcement_migrating_from_imdsv1_to_imdsv2/)
- [Hacking the Cloud: Bypass credential exfiltration detection](https://github.com/Hacking-the-Cloud/hackingthe.cloud/blob/main/content/aws/avoiding-detection/steal-keys-undetected.md)
- [Hacking the Cloud: Introduction to the instance metadata service](https://github.com/Hacking-the-Cloud/hackingthe.cloud/blob/main/content/aws/general-knowledge/intro_metadata_service.md)
- [Mandiant: Old Services, New Tricks, Cloud Metadata Abuse by UNC2903](https://cloud.google.com/blog/topics/threat-intelligence/cloud-metadata-abuse-unc2903)
- [Wiz: IMDS Abused, Hunting Rare Behaviors to Uncover Exploits](https://www.wiz.io/blog/imds-anomaly-hunting-zero-day)
