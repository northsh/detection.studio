# AWS

> Collect CloudTrail and the AWS logs around it without gaps, map its fields for Sigma, and alert when someone weakens the controls that protect your accounts.

Source: https://detection.studio/docs/sources/aws

> [!TIP] Page summary
> - Create one multi-region organization trail from a separate logging account, deliver it to an S3 bucket with Object Lock, and read that bucket into your SIEM through SQS.
> - Protect the trail, GuardDuty and Config with service control policies (SCPs), then alert on every call that would weaken them, as an SCP doesn't stop the management account or a service-linked role.
> - Alert on account and bucket changes to S3 Block Public Access. SigmaHQ's rule only sees one of the four calls, so use the fixed rule below.
> - Add data events, VPC Flow Logs and Route 53 Resolver query logs only where you'll write rules for them, since you pay for each event.

An attacker with AWS keys works through the same API your engineers use, so CloudTrail is the only place most of the intrusion shows up. The other AWS logs fill in what CloudTrail leaves out: GuardDuty's findings, network flows, DNS queries and S3 object reads. Stopping the trail itself has its own page, [CloudTrail and GuardDuty tampering](https://detection.studio/docs/deeper/cloudtrail-stopped).

## Collecting the AWS logs

Start from what's on by default. CloudTrail Event history keeps 90 days of management events in each region with no setup, and you can't turn it off. It's your fallback when your trail breaks, but it's per region, has no data events and only takes one filter attribute per search. You'll want a trail.

| Log | Default | Delay | Cost and limits |
| --- | --- | --- | --- |
| CloudTrail management events | Event history only, 90 days | See [event triggers](#cloudtrail-event-triggers) | The first copy of management events in a trail is free, and each extra copy is billed |
| CloudTrail data events (S3 object reads, Lambda invokes) | Off | Same as management events | Billed per 100,000 events, with no free copy |
| CloudTrail Insights | Off | Up to 36 hours for the first Insights event | Billed per event analyzed, single region |
| CloudTrail Lake | Off | Minutes | Billed for ingestion and per query, with retention up to 2,557 days (7 years) |
| GuardDuty findings | Off | EventBridge within 5 minutes for a new finding, repeats every 6 hours by default | Billed per volume of logs analyzed |
| VPC Flow Logs | Off | 10-minute aggregation by default (1 minute optional), then about 5 minutes to CloudWatch Logs or 10 to S3 | Billed as vended logs at the destination |
| Route 53 Resolver query logs | Off | Minutes | Billed at the destination |
| S3 server access logs | Off | Best effort, most within a few hours | Free to deliver, some records go missing |
| AWS Config | Off | Minutes | Billed per configuration item recorded |

Use an organization trail, created from the management account or a delegated administrator.

```bash
aws cloudtrail create-trail --name org-trail --s3-bucket-name example-org-cloudtrail \
  --is-multi-region-trail --is-organization-trail --enable-log-file-validation
aws cloudtrail start-logging --name org-trail
```

AWS's docs say member accounts can see it but can't remove or change it, and only the management account or delegated administrator can. That's the control that stops an attacker with administrator rights in one workload account from going dark, so put the trail's bucket in a logging account the workload accounts can't delete from. The bucket retention and re-ingest steps are on [Cloud audit logs](https://detection.studio/docs/coverage/telemetry#cloud-audit-logs).

Treat S3 server access logs as a backup and use data events for detection. AWS calls their delivery best effort, so a rule over them can miss the one `GetObject` you care about. Data events for every S3 bucket in a busy account cost more than the rest of CloudTrail combined, so turn them on with advanced event selectors for the buckets that hold secrets, backups and customer data.

### Into each SIEM

Every SIEM reads the trail's bucket the same way: S3 sends an event notification to an SQS queue, and the SIEM polls the queue for new object keys.

| SIEM | Collector | CloudTrail index or table |
| --- | --- | --- |
| [Splunk](https://detection.studio/docs/splunk) | Splunk Add-on for AWS, SQS-based S3 input | Sourcetype `aws:cloudtrail`, JSON field names kept |
| [Elastic](https://detection.studio/docs/elastic) | AWS integration, CloudTrail data stream | `logs-aws.cloudtrail-*`, ECS names |
| [Sentinel](https://detection.studio/docs/sentinel) | Amazon Web Services S3 connector | The `AWSCloudTrail` table, with its own column names |
| Amazon Security Lake | Native source | OCSF in Parquet, queried with Athena, see [Data lakes](https://detection.studio/docs/datalake) |

GuardDuty findings arrive through EventBridge or Security Hub, so collect them separately and keep them even if a CloudTrail pipeline breaks. GuardDuty only reads CloudTrail, VPC Flow Logs and DNS logs from AWS's own feeds, so its findings keep coming when you've turned your own flow logs off.

## CloudTrail event triggers

| Property | Detail |
| --- | --- |
| Written when | An identity or AWS service calls a supported API, or someone signs in to the AWS console, whether or not it succeeds |
| Not written when | The call is a data event, such as S3 `GetObject` or Lambda `Invoke`, and no event selector covers it |
| Written on | The Region of the call. IAM, CloudFront and global-endpoint STS calls go to `us-east-1`, and regional STS calls stay in their Region |
| Setting | A multi-Region trail for management events. Add event selectors for data events |
| Volume | High for KMS, where `Encrypt`, `Decrypt` and `GenerateDataKey` are over 99% of KMS events |

CloudTrail delivers an event about 5 minutes after the call on average, with no guarantee. A single-Region trail outside `us-east-1` misses new IAM users and access keys.

A failed API call keeps its `eventName` and adds an `errorCode`, so `CreateAccessKey` alone also matches denied attempts. A failed `ConsoleLogin` has no `errorCode`. It sets `errorMessage` to `Failed authentication` and `responseElements.ConsoleLogin` to `Failure`, so a filter on `errorCode` keeps the failed sign-ins.

Rules that read it: [CloudTrail and GuardDuty tampering](https://detection.studio/docs/deeper/cloudtrail-stopped), [Group by identity](https://detection.studio/docs/deeper/identity-grouping), [Honey credentials and canaries](https://detection.studio/docs/deeper/honeytokens), [IAM user backdoors](https://detection.studio/docs/deeper/iam-persistence).

## Fields and the Sigma logsource

SigmaHQ's AWS rules use `product: aws` and `service: cloudtrail`, with field names written as dotted paths into CloudTrail's JSON. Splunk keeps those names, and the other SIEMs need a [pipeline](https://detection.studio/docs/data-quality/field-mapping). [CloudTrail pipelines per SIEM](https://detection.studio/docs/data-quality/field-mapping#cloud-logs-per-siem) shows one for Splunk, Elastic, Sentinel and Loki, so this table only lists the fields you'll use most.

| CloudTrail field | Use it for |
| --- | --- |
| `eventSource`, `eventName` | The service and API call, such as `s3.amazonaws.com` and `PutBucketPublicAccessBlock` |
| `userIdentity.type` | `Root`, `IAMUser`, `AssumedRole`, `AWSService` and others |
| `userIdentity.arn` | The caller. For a role, it includes the session name, which the caller chooses |
| `userIdentity.sessionContext.sessionIssuer.arn` | The role behind an assumed-role session, the field to exclude automation by |
| `userIdentity.accessKeyId` | Keys starting `AKIA` are long-term, `ASIA` are temporary |
| `sourceIPAddress`, `userAgent` | Where the call came from. Services calling on your behalf show a service name instead of an IP |
| `errorCode` | Missing on success, `AccessDenied` and others on failure |
| `requestParameters`, `responseElements` | The call's input and output, with a shape that varies by API |
| `recipientAccountId` | The account the event belongs to, the field to group an organization trail by |

Match the role by `sessionIssuer.arn`, not `userIdentity.arn`. An attacker who assumes your Terraform role picks the session name, so a filter on the session name is a filter the attacker controls. [IAM user backdoors](https://detection.studio/docs/deeper/iam-persistence) explains why you should compare `responseElements` instead of `requestParameters` for key creation.

## Hardening controls and their events

Each control below comes from AWS's Foundational Security Best Practices (FSBP), the CIS AWS Foundations Benchmark, or ASD's guidance on event logging. The event names are how you'll see someone weaken it.

| Control | CloudTrail `eventName` that weakens it |
| --- | --- |
| Multi-region organization trail with log file validation (FSBP, CIS) | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, see [CloudTrail and GuardDuty tampering](https://detection.studio/docs/deeper/cloudtrail-stopped) |
| GuardDuty in every account and region (FSBP) | `DeleteDetector`, `UpdateDetector`, `CreateIPSet`, `DisassociateFromAdministratorAccount` |
| SCPs that deny the calls above to member accounts | `DetachPolicy`, `UpdatePolicy`, `DeletePolicy` and `LeaveOrganization` from `organizations.amazonaws.com` |
| No root access keys, MFA on root, root used rarely (FSBP, CIS) | `ConsoleLogin` or any call with `userIdentity.type: Root`, `CreateAccessKey` by root, `DeactivateMFADevice` |
| People sign in through IAM Identity Center, not IAM users | `CreateUser`, `CreateLoginProfile`, and Identity Center's `EnableExternalIdPConfigurationForDirectory` |
| Access keys rotated within 90 days, unused keys removed (CIS) | `CreateAccessKey` for another user, `UpdateAccessKey` that reactivates a key, see [IAM user backdoors](https://detection.studio/docs/deeper/iam-persistence) |
| IMDSv2 required on EC2 (FSBP EC2.8, CIS) | `ModifyInstanceMetadataOptions` with `HttpTokens` set to `optional`, `ModifyInstanceMetadataDefaults`, see [Instance metadata credentials](https://detection.studio/docs/deeper/metadata-credentials) |
| S3 Block Public Access on the account and buckets (FSBP, CIS) | `PutAccountPublicAccessBlock`, `DeleteAccountPublicAccessBlock`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock` |
| AWS Config recording (FSBP, CIS) | `StopConfigurationRecorder`, `DeleteDeliveryChannel` |
| VPC Flow Logs and DNS query logging (CIS, ASD) | `DeleteFlowLogs`, `DeleteResolverQueryLogConfig`, `DisassociateResolverQueryLogConfig` |

ASD's event logging guidance asks you to log control plane operations, including reads, writes, admin changes and sign-ins. That's a trail with management events for reads and writes. A trail that only records write events misses the `List*` and `Get*` calls attackers make while they look around.

## Hardening guides

Start with the AWS Security Reference Architecture. It decides which account holds the trail, GuardDuty and Security Hub, and the controls above assume that layout. Then turn on FSBP in Security Hub CSPM to track drift, and use CIS when an auditor asks for it.

<Cards>
<Card title="AWS: Security Reference Architecture" icon="shield" href="https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/">The multi-account layout for AWS security services. Read the Log Archive and Security Tooling account sections first, since they decide where your detections run.</Card>
<Card title="AWS: Foundational Security Best Practices" icon="shield" href="https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards-fsbp.html">The control list Security Hub CSPM scores your accounts against. Start with the CloudTrail, GuardDuty and IAM controls, which map to the table above.</Card>
<Card title="CIS: AWS Foundations Benchmark" icon="shield" href="https://cisecurity.org/benchmark/amazon_web_services">The consensus benchmark auditors ask for, free as a PDF for non-commercial use. Its logging and monitoring sections list the CloudTrail calls to alert on.</Card>
<Card title="ASD: Cloud computing security for tenants" icon="shield" href="https://www.cyber.gov.au/business-government/protecting-devices-systems/cloud-computing/cloud-computing-security-for-tenants">ASD's risk table and mitigations for cloud tenants. Read the mitigations on administration and logging first.</Card>
<Card title="AWS: SRA examples on GitHub" icon="shield" href="https://github.com/aws-samples/aws-security-reference-architecture-examples">CloudFormation and Terraform that deploy the reference architecture across an organization. Read it to see which delegated administrator each service gets.</Card>
</Cards>

These settings go beyond the table above, and each one adds CloudTrail events to write rules for.

- Attach resource control policies that deny access to S3 buckets, KMS keys and STS roles from principals outside your organization. They cap what a resource policy can grant, so a careless bucket policy can't open data to an outside account. See [AWS: Resource control policies](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html).
- Set the EC2 IMDS defaults with a declarative policy from the management account. Account administrators can't change the value, which closes the `ModifyInstanceMetadataDefaults` path in the table. See [AWS: Declarative policy syntax and examples](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_declarative_syntax.html).
- Turn on centralized root access for member accounts, then delete their root credentials. Privileged tasks run as short sessions through `AssumeRoot`, so alert on that call from anything but your security account. See [AWS: Centralize root access for member accounts](https://docs.aws.amazon.com/en_us/IAM/latest/UserGuide/id_root-enable-root-access.html).
- Create an IAM Access Analyzer unused access analyzer with a tracking period such as 90 days. Its findings list unused roles, access keys and passwords, the credentials attackers reuse. See [AWS: IAM Access Analyzer findings](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html).
- Make one member account the GuardDuty delegated administrator in all Regions and set auto-enable to `ALL`. The `NEW` setting leaves existing member accounts out. See [AWS: Setting organization auto-enable preferences](https://docs.aws.amazon.com/guardduty/latest/ug/set-guardduty-auto-enable-preferences.html).

## Common rule failures

SigmaHQ's rule for S3 Block Public Access watches one event name, `PutBucketPublicAccessBlock`, and checks whether any of its four settings is set to `false`. The rule below is a trimmed copy of it.

```sigma live exercise focus="6-13"
title: AWS bucket Block Public Access weakened
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName: PutBucketPublicAccessBlock
  weaken:
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.IgnorePublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicPolicy: false
    - requestParameters.PublicAccessBlockConfiguration.RestrictPublicBuckets: false
  condition: selection and weaken
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker allows public policies on one bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": true, "_note": "An attacker removes the bucket's Block Public Access setting entirely", "eventSource": "s3.amazonaws.com", "eventName": "DeleteBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups"}},
  {"_expect": true, "_note": "An attacker turns off Block Public Access for the whole account", "eventSource": "s3.amazonaws.com", "eventName": "PutAccountPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": false, "IgnorePublicAcls": false, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": false, "_note": "An engineer turns all four settings on for a new bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/platform-admin/jane.doe"}, "sourceIPAddress": "198.51.100.10", "requestParameters": {"bucketName": "contoso-reports", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}}}
]
```

Before reading on, try to make the second and third events alert. Removing the setting is a different API call from weakening it, and the account-level setting, which FSBP checks, logs its own event name.

## How to fix it

> [!SUCCESS]- Show the answer
> Add the account-level put and both delete calls, and drop failed calls, which carry an `errorCode`. The fixed rule catches every change, including the public website bucket your Terraform role opens on purpose. Exclude that role in a [filter file](https://detection.studio/docs/filtering) by its role ARN and the buckets it's allowed to open, so a person using the same role on any other bucket still alerts.

```sigma live focus="7-24"
title: AWS S3 Block Public Access weakened or removed
id: 3f0c2a8e-6b1d-4c57-9a2e-8d4b7e1f5a90
logsource:
  product: aws
  service: cloudtrail
detection:
  put:
    eventSource: s3.amazonaws.com
    eventName:
      - PutBucketPublicAccessBlock
      - PutAccountPublicAccessBlock
  weaken:
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.IgnorePublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicPolicy: false
    - requestParameters.PublicAccessBlockConfiguration.RestrictPublicBuckets: false
  delete:
    eventSource: s3.amazonaws.com
    eventName:
      - DeleteBucketPublicAccessBlock
      - DeleteAccountPublicAccessBlock
  failed:
    errorCode|exists: true
  condition: ((put and weaken) or delete) and not failed
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker allows public policies on one bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": true, "_note": "An attacker removes the bucket's Block Public Access setting entirely", "eventSource": "s3.amazonaws.com", "eventName": "DeleteBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups"}},
  {"_expect": true, "_note": "An attacker turns off Block Public Access for the whole account", "eventSource": "s3.amazonaws.com", "eventName": "PutAccountPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": false, "IgnorePublicAcls": false, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": false, "_note": "The same call is denied by an SCP", "eventSource": "s3.amazonaws.com", "eventName": "DeleteAccountPublicAccessBlock", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24"},
  {"_expect": false, "_note": "Terraform opens the public website bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/terraform-deploy/ci-run-4812", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/terraform-deploy"}}}, "sourceIPAddress": "198.51.100.7", "requestParameters": {"bucketName": "public-assets-www", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": true, "_note": "Someone uses the Terraform role to open the backups bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/terraform-deploy/ci-run-4813", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/terraform-deploy"}}}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}}
]
```
```yaml filter focus="8-11"
title: Block Public Access changes made by Terraform
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - 3f0c2a8e-6b1d-4c57-9a2e-8d4b7e1f5a90 # AWS S3 Block Public Access weakened or removed
  terraform:
    userIdentity.sessionContext.sessionIssuer.arn: arn:aws:iam::111122223333:role/terraform-deploy
    requestParameters.bucketName|startswith: public-assets-
  condition: not terraform
```

The denied call in the test events gets its own alert at low severity. An SCP that blocks a weakening call is working, but the caller who tried it is still someone you'll want to look at.

## Hunting tips

| Hunt | Search |
| --- | --- |
| Long-term keys from new places | Calls where `userIdentity.accessKeyId` starts with `AKIA`, grouped by key and `sourceIPAddress`. People should sign in through Identity Center, so long-term keys belong to a short list of integrations with known addresses |
| Instance role credentials used outside AWS | SigmaHQ's IMDS rule matches calls from EC2 role sessions. Compare `sourceIPAddress` with your VPC egress addresses, as [Instance metadata credentials](https://detection.studio/docs/deeper/metadata-credentials) explains |
| Bursts of `AccessDenied` | Count `errorCode` values per caller over 10 minutes. A new key that fails across many services is someone working out what it can do, and Insights' error-rate events find the same thing a day later |
| `GetCallerIdentity` first | The first call made with a stolen key is often `sts:GetCallerIdentity`. SigmaHQ has a rule for TruffleHog's user agent doing it |
| Root activity | Any `userIdentity.type: Root` event outside `AwsServiceEvent`. Few tasks need root, so each one should match a ticket |
| Quiet regions | Management events from regions you don't run workloads in. A multi-region trail records them, and an attacker mining in a spare region shows up there first |

Every rule on this page fires only while the trail delivers. Pair them with a [silent source alert](https://detection.studio/docs/deeper/silent-hosts) on CloudTrail volume per account, and plan each rule's look-back from [Late events](https://detection.studio/docs/time#late-events), as a 5-minute delivery delay means a 5-minute schedule misses events.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [AWS Bucket Block Public Access Weakened](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_bucket_block_public_access_weakened.yml) | SigmaHQ/sigma | `PutBucketPublicAccessBlock` only, without the account-level or delete calls |
| [AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml) | SigmaHQ/sigma | Any root call that isn't an `AwsServiceEvent` |
| [AWS Successful Console Login Without MFA](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_console_login_success_without_mfa.yml) | SigmaHQ/sigma | `ConsoleLogin` with `additionalEventData.MFAUsed` set to `NO` |
| [AWS Identity Center Identity Provider Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_sso_idp_change.yml) | SigmaHQ/sigma | Identity Center's external identity provider turned on, off or swapped |
| [AWS GuardDuty Detector Deleted Or Updated](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_guardduty_detector_deleted_or_updated.yml) | SigmaHQ/sigma | `DeleteDetector` and `UpdateDetector` |
| [AWS Config Disabling Channel/Recorder](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_config_disable_recording.yml) | SigmaHQ/sigma | `StopConfigurationRecorder` and `DeleteDeliveryChannel` |
| [AWS VPC Flow Logs Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_vpc_flow_logs_deleted.yml) | SigmaHQ/sigma | Successful `DeleteFlowLogs` |
| [Malicious Usage Of IMDS Credentials Outside Of AWS Infrastructure](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_imds_malicious_usage.yml) | SigmaHQ/sigma | EC2 role sessions, which you narrow by source address |
| [AWS EnableRegion Command Monitoring](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_region_enabled.yml) | SigmaHQ/sigma | An opt-in region switched on, the setup for working in a quiet region |

## References

- [AWS: How CloudTrail works](https://github.com/awsdocs/aws-cloudtrail-user-guide/blob/master/doc_source/how-cloudtrail-works.md)
- [AWS: Creating a trail for an organization](https://github.com/awsdocs/aws-cloudtrail-user-guide/blob/master/doc_source/creating-trail-organization.md)
- [AWS: Logging data events](https://github.com/awsdocs/aws-cloudtrail-user-guide/blob/master/doc_source/logging-data-events-with-cloudtrail.md)
- [AWS: Logging Insights events](https://github.com/awsdocs/aws-cloudtrail-user-guide/blob/master/doc_source/logging-insights-events-with-cloudtrail.md)
- [AWS: CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/)
- [AWS: VPC Flow Logs](https://github.com/awsdocs/amazon-vpc-user-guide/blob/master/doc_source/flow-logs.md)
- [AWS: Monitoring GuardDuty findings with EventBridge](https://github.com/awsdocs/amazon-guardduty-user-guide/blob/master/doc_source/guardduty_findings_cloudwatch.md)
- [AWS: S3 server access logging](https://github.com/awsdocs/amazon-s3-developer-guide/blob/master/doc_source/ServerLogs.md)
- [AWS: Example SCPs for GuardDuty](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_examples_guardduty.html)
- [AWS Security Blog: Get the full benefits of IMDSv2 and disable IMDSv1](https://aws.amazon.com/blogs/security/get-the-full-benefits-of-imdsv2-and-disable-imdsv1-across-your-aws-infrastructure)
- [Datadog: S3 public access block removed](https://docs.datadoghq.com/security/default_rules/aws-s3-public-access-block-removed/)
- [ASD: Best practices for event logging and threat detection](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/best-practices-for-event-logging-and-threat-detection)
- [Wiz: Using service control policies to protect security baselines](https://www.wiz.io/blog/using-service-control-policies-to-protect-security-baselines)
- [SigmaHQ: AWS CloudTrail rules](https://github.com/SigmaHQ/sigma/tree/master/rules/cloud/aws/cloudtrail)
- [AWS: CloudTrail concepts](https://github.com/awsdocs/aws-cloudtrail-user-guide/blob/master/doc_source/cloudtrail-concepts.md)
- [AWS: Console sign-in events](https://github.com/awsdocs/aws-cloudtrail-user-guide/blob/master/doc_source/cloudtrail-event-reference-aws-console-sign-in-events.md)
