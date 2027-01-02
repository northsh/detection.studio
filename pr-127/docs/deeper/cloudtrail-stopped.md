# CloudTrail and GuardDuty tampering

> Catch an attacker who stops, deletes or narrows a CloudTrail trail, or switches off GuardDuty, before they do anything else in AWS.

Source: https://detection.studio/docs/deeper/cloudtrail-stopped

> [!TIP] Page summary
> - Alert at high severity on `StopLogging`, `DeleteTrail`, `UpdateTrail` and `PutEventSelectors`, on `PutBucketLifecycle` against the trail's bucket, and on GuardDuty `DeleteDetector`, `UpdateDetector` with `enable: false`, `CreateIPSet`, archive filters and leaving the administrator account.
> - Exclude your infrastructure-as-code role by its role ARN in a [filter file](https://detection.studio/docs/filtering), not by session name or user agent.
> - Run the rule from a second account that owns an organization trail, because a member account can't stop that trail.

An attacker with administrator keys in an AWS account can silence CloudTrail or GuardDuty with a single API call. They usually want both quiet before they start mining or copying S3 buckets, so that what comes next leaves no record and no findings. Stratus Red Team ships the CloudTrail half as ready-made techniques (`aws.defense-evasion.cloudtrail-stop`, `cloudtrail-delete`, `cloudtrail-event-selectors` and `cloudtrail-lifecycle-rule`). Expect a red team to run all four.

If a trail goes quiet, start with CloudTrail Event history. CloudTrail records the call that stops the trail, and each call in the table below is a management event. Even when the trail stops, the 90 days of management events in Event history can't be switched off. You can still find the evidence with `LookupEvents`.

| Call | Effect | Logged as |
| --- | --- | --- |
| `StopLogging` | The trail stops delivering, its configuration stays | `cloudtrail.amazonaws.com`, `StopLogging` |
| `DeleteTrail` | The trail is gone | `cloudtrail.amazonaws.com`, `DeleteTrail` |
| `UpdateTrail` | Delivery moves to a bucket the attacker controls, or the trail stops being multi-region | `cloudtrail.amazonaws.com`, `UpdateTrail` |
| `PutEventSelectors` | The trail keeps running but records no management events | `cloudtrail.amazonaws.com`, `PutEventSelectors` |
| `DeleteDetector`, `UpdateDetector` | GuardDuty stops producing findings | `guardduty.amazonaws.com` |
| `CreateIPSet` | GuardDuty trusts the attacker's addresses | `guardduty.amazonaws.com` |

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [CloudTrail management events](https://detection.studio/docs/sources/aws#cloudtrail-event-triggers) | An identity or AWS service calls a supported API, or someone signs in to the AWS console, whether or not it succeeds | [A multi-region trail](https://detection.studio/docs/sources/aws#collecting-the-aws-logs) |

## Matching the API names

Most people start with SigmaHQ's [AWS CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml), which matches three API names and is sound as far as it goes. You can run it against a morning in which an attacker tries the three trail techniques one after another.

```sigma live exercise focus="6-11"
title: CloudTrail trail stopped or deleted
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - UpdateTrail
      - DeleteTrail
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker stops the organization's main trail", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker deletes a regional trail", "eventSource": "cloudtrail.amazonaws.com", "eventName": "DeleteTrail", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "eu-trail"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker keeps the trail running but drops every management event", "eventSource": "cloudtrail.amazonaws.com", "eventName": "PutEventSelectors", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"trailName": "main-trail", "eventSelectors": [{"readWriteType": "ReadOnly", "includeManagementEvents": false}]}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "A dashboard reads the trail's status", "eventSource": "cloudtrail.amazonaws.com", "eventName": "GetTrailStatus", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleAudit/dashboard"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "192.0.2.10"}
]
```

The event selector change gets through, and it's the one to worry about most. `PutEventSelectors` leaves `GetTrailStatus` reporting `IsLogging: true`. A health check that only watches the trail's status stays green while the trail records no management events. Before reading on, try to extend the rule so the selector change matches and the status read still doesn't.

## How to fix it

> [!SUCCESS]- Show the answer
> Adding `PutEventSelectors` and `PutInsightSelectors` to the list closes the gap. A legitimate selector change is rare enough that a human should look at every one. Don't match on the selectors themselves, because advanced event selectors can express the same "record nothing" in many shapes. The GuardDuty calls come from SigmaHQ's [GuardDuty Detector Deleted Or Updated](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_guardduty_detector_deleted_or_updated.yml) and [GuardDuty Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_guardduty_disruption.yml), folded into one rule so that one filter file covers both services. Two more GuardDuty calls blind the detector without switching it off, a `CreateFilter` with the `ARCHIVE` action and leaving the administrator account. The filter auto-archives findings before anyone sees them, and leaving takes a member out of your central view.
>
> Pin the last selection to your trail's bucket name. Lifecycle changes on other buckets are routine. It covers Stratus `cloudtrail-lifecycle-rule`, where an attacker sets the logging bucket to expire objects after a day. `PutBucketLifecycle` is a bucket-level S3 call, which CloudTrail records as a management event by default.

```sigma live focus="7-40"
title: CloudTrail or GuardDuty switched off or narrowed
id: 4b1f6a2e-8c3d-4e57-9a10-6d2c7e3f9b41
logsource:
  product: aws
  service: cloudtrail
detection:
  selection_trail:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - UpdateTrail
      - DeleteTrail
      - PutEventSelectors
      - PutInsightSelectors
  selection_guardduty_delete:
    eventSource: guardduty.amazonaws.com
    eventName:
      - DeleteDetector
      - CreateIPSet
      - UpdateIPSet
  selection_guardduty_disable:
    eventSource: guardduty.amazonaws.com
    eventName: UpdateDetector
    requestParameters.enable: false
  selection_guardduty_archive:
    eventSource: guardduty.amazonaws.com
    eventName: CreateFilter
    requestParameters.action: ARCHIVE
  selection_guardduty_leave:
    eventSource: guardduty.amazonaws.com
    eventName:
      - DisassociateFromAdministratorAccount
      - DisassociateFromMasterAccount
  selection_log_bucket:
    eventSource: s3.amazonaws.com
    eventName: PutBucketLifecycle
    requestParameters.bucketName: example-org-cloudtrail-logs
  filter_failed:
    errorCode|exists: true
  condition: 1 of selection_* and not filter_failed
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker stops the organization's main trail", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker keeps the trail running but drops every management event", "eventSource": "cloudtrail.amazonaws.com", "eventName": "PutEventSelectors", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"trailName": "main-trail", "eventSelectors": [{"readWriteType": "ReadOnly", "includeManagementEvents": false}]}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker suspends the GuardDuty detector", "eventSource": "guardduty.amazonaws.com", "eventName": "UpdateDetector", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"detectorId": "12abc34d567e8fa901bc2d34e56789f0", "enable": false}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker adds their own range as a trusted GuardDuty IP set", "eventSource": "guardduty.amazonaws.com", "eventName": "CreateIPSet", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "corp-scanners", "format": "TXT", "activate": true}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker auto-archives every GuardDuty finding", "eventSource": "guardduty.amazonaws.com", "eventName": "CreateFilter", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"detectorId": "12abc34d567e8fa901bc2d34e56789f0", "name": "noise", "action": "ARCHIVE"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker expires the trail's log bucket after one day", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketLifecycle", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"bucketName": "example-org-cloudtrail-logs"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "An administrator changes the GuardDuty finding frequency", "eventSource": "guardduty.amazonaws.com", "eventName": "UpdateDetector", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleSecurityAdmin/carol"}, "requestParameters": {"detectorId": "12abc34d567e8fa901bc2d34e56789f0", "findingPublishingFrequency": "FIFTEEN_MINUTES"}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": false, "_note": "A low-privilege key tries to stop the trail and is denied", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/reporting"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "198.51.100.9"},
  {"_expect": false, "_note": "A key without the right scope tries to delete the trail and fails", "eventSource": "cloudtrail.amazonaws.com", "eventName": "DeleteTrail", "errorCode": "TrailNotFoundException", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/reporting"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "198.51.100.9"},
  {"_expect": false, "_note": "A dashboard reads the trail's status", "eventSource": "cloudtrail.amazonaws.com", "eventName": "GetTrailStatus", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleAudit/dashboard"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "192.0.2.10"}
]
```

The rule drops every failed call on purpose, whatever its `errorCode`, because a denied or malformed `StopLogging` means the trail kept running. A denied call is still a strong sign of a stolen key probing its permissions. Count it in an [identity-grouped correlation](https://detection.studio/docs/deeper/identity-grouping) rather than paging someone for it here. The Athena tab is there for the day the trail did stop. The S3 objects it delivered before the call are still queryable, and Athena reads them without a SIEM in the path.

## Excluding the Terraform role

Exclude your Terraform or CloudFormation role by `userIdentity.sessionContext.sessionIssuer.arn`, which is the role's ARN without the session name. Your own pipeline changes trails and detectors too, usually from that one role. The session name and the user agent are both chosen by whoever calls `AssumeRole` or the API, so an attacker can copy them, while assuming the role requires its trust policy to allow them.

```yaml [filters/terraform-role.yml]
title: Contoso Terraform role manages audit services
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - 4b1f6a2e-8c3d-4e57-9a10-6d2c7e3f9b41 # CloudTrail or GuardDuty switched off or narrowed
  selection:
    userIdentity.sessionContext.sessionIssuer.arn: 'arn:aws:iam::111122223333:role/ExampleTerraformApply'
  condition: not selection
```

If your Terraform role can be assumed from every CI job in the organization, this filter turns into a bypass for anyone who can push to a pipeline. In that case, keep the alert and route it to the platform team's channel at low severity. Rely on the change ticket to close it.

## Severity and blind spots

The tampering rule deserves a page. Each hit is either a planned change or an attacker hiding the next step. It misses two calls, as removing VPC flow logs (`DeleteFlowLogs`) and leaving the organization (`LeaveOrganization`) both blind you without touching CloudTrail or GuardDuty, so add them to the same rule once it is stable.

Before you tune these rules, check whether your trail covers only one region. Switch to a multi-region trail to capture management events from global services and each enabled region, including regions where you wouldn't expect activity.

## Hunting tips

Add GuardDuty's own finding as a second source. When a trail stops, GuardDuty raises an `IAMUser/CloudTrailLoggingDisabled` finding. Datadog Security Labs lists it beside the `StopLogging` event in its write-up of the attack. The finding reaches you through EventBridge or Security Hub. It still arrives if a broken pipeline drops the CloudTrail event, unless the attacker disabled the detector first.

Treat CloudTrail as a record of the APIs AWS chose to log. Datadog found that the undocumented `iamadmin` service, which the console uses, returned IAM data with no CloudTrail event until AWS fixed it in October 2022. GuardDuty missed it too, as it reads CloudTrail. Datadog's later research found more gaps in other services. Keep a [silent hosts](https://detection.studio/docs/deeper/silent-hosts) style check on event volume beside this rule, as it catches gaps a tampering rule can't see.

## Testing with Atomic Red Team

The [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) creates its own trail with Terraform, then updates, stops and deletes it. Your real trail isn't touched. Expect the fixed rule to alert once for each of `UpdateTrail`, `StopLogging` and `DeleteTrail`.

```powershell
$guid = '9c10dc6b-20bd-403a-8e67-50ef7d07ed4e'
Invoke-AtomicTest T1685.002 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1685.002 -TestGuids $guid
Invoke-AtomicTest T1685.002 -TestGuids $guid -Cleanup
```

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [AWS Config Disabling Channel/Recorder](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_config_disable_recording.yml) | SigmaHQ/sigma | `StopConfigurationRecorder` and `DeleteDeliveryChannel`, the configuration history beside CloudTrail |
| [AWS VPC Flow Logs Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_vpc_flow_logs_deleted.yml) | SigmaHQ/sigma | Successful `DeleteFlowLogs`, the blind spot listed above (experimental) |
| [AWS SecurityHub Findings Evasion](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_securityhub_finding_evasion.yml) | SigmaHQ/sigma | `BatchUpdateFindings`, `UpdateFindings` and insight changes, used to bury the findings this page's rule raises |
| [AWS CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml) | SigmaHQ/sigma | `StopLogging`, `UpdateTrail` and `DeleteTrail` only, so add `PutEventSelectors` yourself |

## References

- [SigmaHQ: AWS CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml)
- [SigmaHQ: AWS GuardDuty Detector Deleted Or Updated](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_guardduty_detector_deleted_or_updated.yml)
- [SigmaHQ: AWS GuardDuty Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_guardduty_disruption.yml)
- [Stratus Red Team: Stop CloudTrail Trail](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-stop/)
- [Stratus Red Team: Disable CloudTrail Logging Through Event Selectors](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-event-selectors/)
- [AWS: S3 bucket-level actions in CloudTrail](https://github.com/awsdocs/amazon-s3-developer-guide/blob/master/doc_source/cloudtrail-logging.md)
- [AWS: Logging management events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [ATT&CK T1685.002: Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/)
- [Datadog Security Labs: Stopping a CloudTrail trail](https://securitylabs.datadoghq.com/cloud-security-atlas/attacks/stopping-cloudtrail-trail)
- [Datadog Security Labs: Undocumented API allows CloudTrail bypass](https://securitylabs.datadoghq.com/articles/iamadmin-cloudtrail-bypass/)
- [Datadog Security Labs: Non-production endpoints as an attack surface in AWS](https://securitylabs.datadoghq.com/articles/non-production-endpoints-as-an-attack-surface-in-aws/)
