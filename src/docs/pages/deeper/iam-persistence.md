---
icon: cloud
title: IAM user backdoors
description: Catch access keys and console passwords created for someone else, and AdministratorAccess attached to an IAM user, with field references in Sigma.
badges: ["T1098.001", "aws / cloudtrail", "fieldref", "filters"]
attack: ["T1098.001", "T1098.003", "T1136.003"]
---

> [!TIP] Page summary
> - Alert when the user who receives a new access key or console password differs from the user who asked for it. Sigma's `fieldref` modifier compares the two fields.
> - Compare against `responseElements`, which CloudTrail fills, not `requestParameters`, which the CLI leaves empty for your own key.
> - Alert on any `AttachUserPolicy` with `AdministratorAccess`, and exclude your onboarding and key rotation roles in a [filter file](/docs/filtering).

If you've rotated a stolen AWS key and the same user still appears in suspicious calls, look back at what happened before you revoked it. Session tokens expire in hours. A second key or a new password on an existing IAM user can keep working after both the original key and the session are gone.

To decide which changes to investigate, you'll need to distinguish people managing their own credentials from someone granting access to another account. The distinction gets harder when the caller is a role or the request leaves out the user's name.

The attacker gives `alice` a second access key, or a console password she didn't have before, and logs in as her. Pacu automates both with `iam__backdoor_users_keys` and `iam__backdoor_users_password`, and Stratus Red Team ships these as `aws.persistence.iam-backdoor-user` and `aws.persistence.iam-create-user-login-profile`. The louder option, creating a fresh user and attaching `AdministratorAccess`, turns up in real intrusions too, including [the one below](#lessons-from-a-real-intrusion).

Start by comparing the caller with the person who received the key. Look up the API call in the table to find which field names the recipient. [Getting started](/docs/first-detection#root-console-sign-in) already builds a `CreateAccessKey` rule and excludes a rotation role.

| Call | Backdoor | The target user is in |
| --- | --- | --- |
| `CreateAccessKey` | A second key for an existing user | `responseElements.accessKey.userName` |
| `CreateLoginProfile` | A console password for a user that had none | `requestParameters.userName` |
| `UpdateLoginProfile` | A new console password for a user that had one | `requestParameters.userName` |
| `AttachUserPolicy` | `AdministratorAccess` on a user | `requestParameters.userName`, `requestParameters.policyArn` |

## Logs to collect

<LogsToCollect />

## Comparing two fields

The [`fieldref`](https://sigmahq.io/docs/basics/modifiers.html) modifier, added in Sigma 2.0, compares a field to another field in the same event instead of to a fixed value. SigmaHQ's [AWS IAM Backdoor Users Keys](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_iam_backdoor_users_keys.yml) uses it to drop keys that a user creates for themselves. Here is a first attempt that compares the requested user name with the caller's.

```sigma live exercise focus="9-10"
title: Access key created for another user
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  filter_self:
    requestParameters.userName|fieldref: userIdentity.userName
  condition: selection and not filter_self
level: high
```
```json events
[
  {"_expect": true, "_note": "A stolen key belonging to bob creates a second key for alice", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "alice"}, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "status": "Active"}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "Alice names herself when she creates a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": {"userName": "alice"}, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAI44QH8DHBEXAMPLE", "status": "Active"}}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": false, "_note": "Alice runs aws iam create-access-key with no user name", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": null, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAJ7EXAMPLEKEY2", "status": "Active"}}, "sourceIPAddress": "192.0.2.10"}
]
```

Look at Alice's request without `--user-name`. When she runs `aws iam create-access-key` that way, AWS creates the key for the caller and CloudTrail records `requestParameters` as `null`. The comparison is missing one of the names it needs, so Alice's own key triggers the rule.

Before reading on, try adjusting `filter_self` so that Alice can create a key for herself either way without triggering the rule.

## How to fix it

> [!SUCCESS]- Show the answer
> The response names the user who got the key, so compare `responseElements.accessKey.userName` instead. `CreateLoginProfile` and `UpdateLoginProfile` need the user name in the request, so the request field works there. Someone changing their own password on the console's security credentials page calls `ChangePassword` instead, which isn't in the selection. That leaves administrators as the usual source of a self-targeted `UpdateLoginProfile`. `AttachUserPolicy` is different. Attaching `AdministratorAccess` to anyone, yourself included, should alert.

```sigma live focus="7-24"
title: IAM user backdoored by another identity
id: 7e2c5d1a-3b4f-4a69-8d0e-5f1a2b3c4d71
logsource:
  product: aws
  service: cloudtrail
detection:
  selection_key:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  filter_key_self:
    responseElements.accessKey.userName|fieldref: userIdentity.userName
  selection_password:
    eventSource: iam.amazonaws.com
    eventName:
      - CreateLoginProfile
      - UpdateLoginProfile
  filter_password_self:
    requestParameters.userName|fieldref: userIdentity.userName
  selection_admin:
    eventSource: iam.amazonaws.com
    eventName: AttachUserPolicy
    requestParameters.policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess'
  condition: (selection_key and not filter_key_self) or (selection_password and not filter_password_self) or selection_admin
level: high
```
```json events
[
  {"_expect": true, "_note": "A stolen key belonging to bob creates a second key for alice", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "alice"}, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "status": "Active"}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "Alice runs aws iam create-access-key with no user name", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": null, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAJ7EXAMPLEKEY2", "status": "Active"}}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": true, "_note": "Bob gives the build user a console password it never had", "eventSource": "iam.amazonaws.com", "eventName": "CreateLoginProfile", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "build-svc", "passwordResetRequired": false}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "Alice, an IAM administrator, resets her own console password through the admin API", "eventSource": "iam.amazonaws.com", "eventName": "UpdateLoginProfile", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": {"userName": "alice"}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": true, "_note": "Bob makes a new user an administrator", "eventSource": "iam.amazonaws.com", "eventName": "AttachUserPolicy", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "support-backup", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "The onboarding role gives a new analyst read-only access", "eventSource": "iam.amazonaws.com", "eventName": "AttachUserPolicy", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/new-dave", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/ExampleOnboarding"}}}, "requestParameters": {"userName": "dave", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, "sourceIPAddress": "192.0.2.20"},
  {"_expect": true, "_note": "The onboarding role creates a key for dave and still matches before the filter file", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/new-dave", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/ExampleOnboarding"}}}, "requestParameters": {"userName": "dave"}, "responseElements": {"accessKey": {"userName": "dave", "accessKeyId": "AKIAJ8EXAMPLEKEY3", "status": "Active"}}, "sourceIPAddress": "192.0.2.20"}
]
```

In the last test, the caller is an assumed role. Since it has no `userIdentity.userName`, the rule treats any key or password it creates as a credential for another user. That's useful when roles rarely create long-lived IAM credentials. If you have a rotation job that needs to do it, record the role in a filter file.

```yaml [filters/onboarding-roles.yml]
title: Contoso onboarding and key rotation roles
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - 7e2c5d1a-3b4f-4a69-8d0e-5f1a2b3c4d71 # IAM user backdoored by another identity
  selection:
    userIdentity.sessionContext.sessionIssuer.arn:
      - 'arn:aws:iam::111122223333:role/ExampleOnboarding'
      - 'arn:aws:iam::111122223333:role/ExampleKeyRotation'
  condition: not selection
```

## Backend support for fieldref

Check the tabs. Each backend treats `fieldref` differently. ES|QL compares the two columns, and SQLite wraps the comparison in `COALESCE` so a missing field counts as "not equal". Splunk's backend 3.2 converts the original rule to a `where` clause but refuses the fixed one with `ORing FieldRef matching is not yet supported by Splunk backend`, so deploy each `selection_*` as its own rule there. The Kusto backend refuses `fieldref` outright, so Sentinel needs a hand-written condition on the `AWSCloudTrail` table:

```kql [Hand-written: Sentinel]
AWSCloudTrail
| where tostring(parse_json(ResponseElements).accessKey.userName) != UserIdentityUserName
```

Backends also disagree on whether a missing field fails the comparison or yields a null. Test the assumed-role event in your SIEM before you trust either behaviour.

## Severity and blind spots

Having fewer IAM users is the best long-term fix. The volume of this high-severity rule follows the number you still have. Once your staff sign in through IAM Identity Center, few long-term credentials are left to backdoor. You can page on any `CreateAccessKey`.

The rule misses persistence through roles and inline policies. A trust policy that names the attacker's own AWS account, set with `CreateRole` or with `UpdateAssumeRolePolicy` on an existing role, gives them a way back with no credentials in yours. An inline `PutUserPolicy` with `"Action": "*"` grants the same rights as `AdministratorAccess`. Each deserves a separate rule.

<Cards>
<Card href="/docs/deeper/identity-grouping">Catch the enumeration that usually comes earlier.</Card>
</Cards>

## Second key on one user

An attacker holding Bob's key can create a second key for Bob himself. The `fieldref` filter reads that as Bob managing his own credentials. IAM allows two keys per user so that rotation can overlap. CloudTrail doesn't say how many keys the user already had, so no single CloudTrail record shows the difference. The IAM credential report does: a user with both `access_key_1_active` and `access_key_2_active` set to `true` for more than a day is either mid-rotation for too long or carrying a key someone else added. Run this daily and alert on any user it prints twice in a row.

```bash
aws iam generate-credential-report >/dev/null   # rerun until State is COMPLETE
aws iam get-credential-report --query Content --output text | base64 -d |
  awk -F, 'NR==1 {for (i = 1; i <= NF; i++) c[$i] = i; next}
    $c["access_key_1_active"] == "true" && $c["access_key_2_active"] == "true" {print $1}'
```

## Lessons from a real intrusion

Attackers also grant admin rights through a group, so add `AttachGroupPolicy` with `AdministratorAccess` and `AddUserToGroup` on your admin groups to `selection_admin`. Datadog Security Labs traced an attacker who started from one leaked long-term access key. They created IAM users such as `adminslabs` and `git-lab965` and gave them admin rights either with `AttachUserPolicy` or through a group. They also tried `CreateLoginProfile` on IAM users, and the detection above already catches those.

Revoking the key didn't end that intrusion. The attacker had deployed a Lambda function behind an API Gateway URL that created IAM users on request. Datadog notes that calls from Lambda carry `exec-env/AWS_Lambda` in `userAgent`. A `CreateUser` or `CreateAccessKey` with that `userAgent` value is rare enough to alert on. Check whether the function is part of your own automation or a way back into the account that still works after revocation.

## Prevention and testing

A service control policy (SCP) can deny the three calls below to every identity in your member accounts, administrators included, except the roles that manage users. The management account is exempt from SCPs, so keep the rule running there.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OnlyOnboardingManagesUserCredentials",
      "Effect": "Deny",
      "Action": [
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile"
      ],
      "Resource": "*",
      "Condition": {
        "ArnNotLike": {
          "aws:PrincipalArn": [
            "arn:aws:iam::*:role/ExampleOnboarding",
            "arn:aws:iam::*:role/ExampleKeyRotation"
          ]
        }
      }
    }
  ]
}
```

The [Atomic Red Team test](/docs/detection-as-code/deployment#run-one-atomic-by-hand) creates an access key for a user named `atomicredteam` with your own credentials. The fixed rule should alert. The caller and the target differ.

```powershell
$guid = '8822c3b0-d9f9-4daf-a043-491160a31122'
Invoke-AtomicTest T1098.001 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1098.001 -TestGuids $guid
Invoke-AtomicTest T1098.001 -TestGuids $guid -Cleanup
```

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [AWS User Login Profile Was Modified](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_update_login_profile.yml) | SigmaHQ/sigma | `UpdateLoginProfile`, but its `fieldref` compares the full `userIdentity.arn` with a bare user name, so the self filter excludes nothing |
| [AWS IAM S3Browser User or AccessKey Creation](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_iam_s3browser_user_or_accesskey_creation.yml) | SigmaHQ/sigma | `CreateUser` and `CreateAccessKey` from the S3 Browser client |
| [AWS IAM Access Key Created](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/aws-identity/aws_iam_access_key_created.yml) | dcrowder252/threat-hunting-detections | Every successful `CreateAccessKey`, a baseline for the credential report check (experimental) |
| [AWS IAM Privilege Escalation via Policy Change](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/aws-identity/aws_iam_privilege_escalation.yml) | dcrowder252/threat-hunting-detections | Successful policy attachments to users, groups and roles, including the group path above (experimental) |

## References

- [SigmaHQ: AWS IAM Backdoor Users Keys](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_iam_backdoor_users_keys.yml)
- [SigmaHQ: AWS IAM S3Browser LoginProfile Creation](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_iam_s3browser_loginprofile_creation.yml)
- [Datadog Security Labs: The attacker doth persist too much, methinks](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/)
- [Stratus Red Team: Create an Access Key on an IAM User](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md)
- [Sigma: Modifiers](https://sigmahq.io/docs/basics/modifiers.html)
- [Pacu: iam__backdoor_users_keys](https://github.com/RhinoSecurityLabs/pacu/blob/master/pacu/modules/iam__backdoor_users_keys/main.py)
- [Stratus Red Team: Create a Login Profile on an IAM User](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-create-user-login-profile/)
- [ATT&CK T1098.001: Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/)
