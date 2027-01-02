---
icon: shield
title: MFA push fatigue
description: Count Okta Verify pushes per user to catch push bombing, then follow a help desk factor reset to the admin role or identity provider that comes next.
badges: ["T1621", "okta", "correlation", "filters"]
attack: ["T1621", "T1098.005", "T1098.003", "T1484.002"]
---

> [!TIP] Page summary
> - Count `system.push.send_factor_verify_push` events per user with a Sigma correlation rule, and alert at 5 pushes in 10 minutes.
> - Page someone when an account whose factors were reset grants an admin role or adds an identity provider within a day. Join on the reset's `target`, as its `actor` is the help desk.
> - Turn on number matching in Okta Verify. It turns a blind approval into a code the attacker has to relay, which is far harder.

A user gets a request from Okta Verify to approve a sign-in they didn't start. They ignore it. Each time someone retries the valid password, the phone buzzes again. Eventually the user may tap Approve to stop the interruptions, especially at night or after a call from someone posing as the help desk.

Lapsus$ and Scattered Spider used this technique, known as push bombing, against Okta and Microsoft tenants in 2022. It remains a risk where pushes don't include a number challenge. ATT&CK lists it as [T1621 Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/).

To understand what the user experienced, compare the prompts Okta sent with the responses it received. A separate check on what happens after a help desk reset can pick up a takeover that involved no prompts at all.

<Screenshot src="/images/docs/mfa-fatigue/push-bombing.png" alt="A phone lock screen at 2:14 a.m. stacked with Okta Verify pushes asking Did you just try to sign in, each near 203.0.113.45, with Deny and Approve buttons and 11 more pushes collapsed below" caption="Each attacker sign-in puts one more push on Alice's lock screen, all from the same address. Without number matching, Approve asks nothing of her, so one tap at 2 a.m. hands over the session." />


The Okta System Log records each step under its own `eventType`. The field names below are Okta's own, and [Okta System Log hunts](/docs/deeper/saas-hunting#resetting-a-users-mfa) shows how Splunk, Elastic and Loki rename them.

| Event type | Meaning |
| --- | --- |
| `system.push.send_factor_verify_push` | Okta sent a push to the user's device |
| `user.authentication.auth_via_mfa` | The outcome of an MFA challenge, with `outcome.result` `SUCCESS` or `FAILURE`, or `UNANSWERED` or `ABANDONED` once MFA abandonment reporting is on |
| `user.mfa.okta_verify.deny_push` | The user pressed Deny on a push, in Okta Classic Engine only, as used by Elastic's [MFA bombing rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/okta/credential_access_okta_mfa_bombing_via_push_notifications.toml) |
| `user.mfa.factor.reset_all`, `user.mfa.factor.deactivate` | Someone removed the user's factors |
| `user.account.report_suspicious_activity_by_enduser` | The user pressed "report suspicious activity" in an Okta security email |

## Logs to collect

<LogsToCollect />

## Counting denials

If one user rejects five pushes, you might suspect someone is harassing them. Try counting denials in the example below and compare that count with the number of prompts Okta sent.

```sigma live exercise focus="7-10"
title: Okta Verify push rejected
name: okta_push_rejected
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.authentication.auth_via_mfa
    debugContext.debugData.factor: OKTA_VERIFY_PUSH
    outcome.result: FAILURE
  condition: selection
level: low
---
title: Repeated Okta Verify push rejections
correlation:
  type: event_count
  rules:
    - okta_push_rejected
  group-by:
    - actor.alternateId
  timespan: 10m
  condition:
    gte: 5
level: high
```
```json events
[
  {"_expect": true, "_note": "Alice rejects a push she did not start", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "FAILURE"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "The attacker's sign-in sends Alice a push", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "Another push arrives while Alice is asleep", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": false, "_note": "Alice approves a push from her own laptop", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "192.0.2.10"}}
]
```
```json replay
[
  {"note": "Six pushes reach Alice in five minutes and she ignores each one", "alert": true, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Six pushes reach six people in five minutes", "alert": false, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "user{n}@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]}
]
```

Compare the two send events with the first replay, where Okta sends six pushes in five minutes and Alice ignores each of them. None produces a `FAILURE`. If the user silences their phone and later approves a request, there may be nothing for the rule to count.

Before reading on, try changing the base rule to count the pushes Okta sent regardless of how the user responded.

## Counting pushes sent

> [!SUCCESS]- Show the answer
> Okta writes `system.push.send_factor_verify_push` for every push it sends, so when you count those per user, you measure the attack itself. Splunk's [Okta MFA Exhaustion Hunt](https://github.com/splunk/security_content/blob/develop/detections/application/okta_mfa_exhaustion_hunt.yml) and [Okta Mismatch Between Source and Response](https://github.com/splunk/security_content/blob/develop/detections/application/okta_mismatch_between_source_and_response_for_verify_push_request.yml) are built on the same event. Rejections stay out of the count. Every rejected push was already counted when Okta sent it. Adding them would let five pushes with three refusals score eight.

```sigma live focus="7-9"
title: Okta Verify push sent
name: okta_push_sent
id: 2d6b8f4a-1c7e-4b3d-9e52-a8f0c1d2e391
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: system.push.send_factor_verify_push
  condition: selection
level: low
---
title: Okta Verify push bombing
correlation:
  type: event_count
  rules:
    - okta_push_sent
  group-by:
    - actor.alternateId
  timespan: 10m
  condition:
    gte: 5
level: high
```
```json events
[
  {"_expect": false, "_note": "Alice rejects a push that was already counted when it was sent", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "FAILURE"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "The attacker's sign-in sends Alice a push", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "Another push arrives while Alice is asleep", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": false, "_note": "Alice approves a push from her own laptop", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "192.0.2.10"}},
  {"_expect": false, "_note": "Bob signs in with a security key and gets no push", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "bob@example.com"}, "debugContext": {"debugData": {"factor": "FIDO_WEBAUTHN"}}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "192.0.2.11"}}
]
```
```json replay
[
  {"note": "Six pushes reach Alice in five minutes and she ignores each one", "alert": true, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Six pushes reach six people in five minutes", "alert": false, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "user{n}@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Bob retries a mistyped password three times", "alert": false, "every": "40s", "events": [
    {"_times": 3, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "bob@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]}
]
```

Five pushes in ten minutes is a starting point that leaves room for a user who mistypes their password, closes the tab and tries again. Look at your own 99th percentile of pushes per user per ten minutes before you settle on a number.

## The service desk filter

Help desk agents who send a push from Okta's own admin tools, to verify a caller before a reset, add to that user's count. If your service desk does that from a fixed address range, exclude it by `client.ipAddress` in a filter file on the base rule.

```yaml [filters/service-desk.yml]
title: Contoso service desk identity checks
logsource:
  product: okta
  service: okta
filter:
  rules:
    - 2d6b8f4a-1c7e-4b3d-9e52-a8f0c1d2e391 # Okta Verify push sent
  selection:
    client.ipAddress|cidr: '198.51.100.0/24'
  condition: not selection
```

Keep the excluded range tight. An attacker on the service desk's network is who you want this rule to see. Tuning the threshold up for the desk's users beats excluding a whole office.

## Takeover after a help desk reset

A phone call to the help desk gets an attacker past MFA with no push at all. [Okta described the sequence](https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection) in 2023: the service desk resets every factor of a highly privileged user, the attacker signs in with the password they already hold, and the account then grants admin roles or adds a second identity provider. CISA's [Scattered Spider advisory](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) reports the same calls in its 2025 update.

| Step | Okta `eventType` | Entra ID `OperationName` |
| --- | --- | --- |
| Reset | `user.mfa.factor.reset_all`, `user.mfa.factor.deactivate` | `Admin deleted security info` |
| New factor | `user.mfa.factor.activate` | `User registered security info` |
| Admin role | `user.account.privilege.grant`, `group.privilege.grant` | `Add member to role`, or `Add member to role completed (PIM activation)` |
| Federation | `system.idp.lifecycle.create` | `Set federation settings on domain`, `Set domain authentication` |

A reset can look routine, as can an administrator granting a role. The sequence becomes more interesting if you find that the account the help desk reset went on to grant a role to another user shortly afterwards. Try following Carol through the two events below to see what a correlation grouped by `actor.alternateId` picks up.

```sigma live exercise focus="32-33"
title: Okta factors reset
name: okta_factors_reset
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.mfa.factor.reset_all
    outcome.result: SUCCESS
  condition: selection
level: low
---
title: Okta admin role granted or identity provider added
name: okta_admin_change
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.account.privilege.grant
      - system.idp.lifecycle.create
    outcome.result: SUCCESS
  condition: selection
level: medium
---
title: Okta admin change by an account whose factors were reset
correlation:
  type: temporal_ordered
  rules:
    - okta_factors_reset
    - okta_admin_change
  group-by:
    - actor.alternateId
  timespan: 1d
level: critical
```
```json events
[
  {"_expect": true, "_note": "The help desk resets Carol's factors after a phone call", "eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com", "type": "User"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "Carol's account makes another user a super administrator", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com", "type": "User"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "debugContext": {"debugData": {"privilegeGranted": "Super administrator"}}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin's role grant is refused", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com", "type": "User"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "FAILURE"}}
]
```
```json replay
[
  {"note": "Carol's factors are reset, then her account creates a super administrator", "alert": true, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Bob's factors are reset, and Dave adds an administrator the same morning", "alert": false, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "bob@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]}
]
```

Carol's takeover raises nothing. Before reading on, compare who the `actor` is in each of her two events, then change the correlation so they share a key.

### Joining target to actor

> [!SUCCESS]- Show the answer
> The help desk is the `actor` of the reset and Carol is in its `target` array. In the role grant Carol is the `actor`, and `target` holds the account she promoted. Sigma's `aliases` gives the two fields one name, `account`, and the correlation groups by that.

```sigma live focus="33-38"
title: Okta factors reset
name: okta_factors_reset
id: 7c1e5a92-3d48-4f6b-8a07-b2f94e6d1c35
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.mfa.factor.reset_all
    outcome.result: SUCCESS
  condition: selection
level: low
---
title: Okta admin role granted or identity provider added
name: okta_admin_change
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.account.privilege.grant
      - system.idp.lifecycle.create
    outcome.result: SUCCESS
  condition: selection
level: medium
---
title: Okta admin change by an account whose factors were reset
correlation:
  type: temporal_ordered
  rules:
    - okta_factors_reset
    - okta_admin_change
  aliases:
    account:
      okta_factors_reset: target.alternateId
      okta_admin_change: actor.alternateId
  group-by:
    - account
  timespan: 1d
level: critical
```
```json events
[
  {"_expect": true, "_note": "The help desk resets Carol's factors after a phone call", "eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com", "type": "User"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "Carol's account makes another user a super administrator", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com", "type": "User"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "debugContext": {"debugData": {"privilegeGranted": "Super administrator"}}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin's role grant is refused", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com", "type": "User"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "FAILURE"}}
]
```
```json replay
[
  {"note": "Carol's factors are reset, then her account creates a super administrator", "alert": true, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Bob's factors are reset, and Dave adds an administrator the same morning", "alert": false, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "bob@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]}
]
```

`target` is an array. Splunk extracts it as `target{}.alternateId`, so map the field in a [pipeline](/docs/data-quality/field-mapping) and replay a real reset before you trust the rule.

An administrator with a new phone sets this off: the help desk resets their factors and they carry on granting roles the same day. If you rehearse resets with a test account, exclude that account and leave the help desk in.

```yaml [filters/reset-drills.yml]
title: Contoso factor reset drills
logsource:
  product: okta
  service: okta
filter:
  rules:
    - 7c1e5a92-3d48-4f6b-8a07-b2f94e6d1c35 # Okta factors reset
  selection:
    target.alternateId: 'reset-drill@example.com'
  condition: not selection
```

The first check is a call to the account's owner on a number from your HR system, asking whether they requested the reset. While you wait, compare `client.ipAddress` on the role grant with the owner's earlier sign-ins. If the owner denies it, revoke the new role and delete the identity provider before you reset the account again, as both keep working without it.

An attacker who waits two days gets past the window. So does one who promotes a second account and works from there. Keep a separate alert on `system.idp.lifecycle.create`, whoever the actor is, and require a second person to approve factor resets for administrators.

## Severity and blind spots

The push count does nothing against an attacker who sends one push at 09:05, when the victim is expecting it. It also misses adversary-in-the-middle phishing that relays the number challenge in real time. Those show up as a successful sign-in from a new device and address, which is a different rule. Phishing-resistant factors such as FIDO2 security keys or Okta FastPass with phishing resistance stop both attacks, so push for that change before tuning this rule further.

## Hunting tips

A user with a phone and a tablet is counted twice per sign-in. Okta sends each push to every push-capable device they have enrolled. [Okta's own mismatch detection](https://github.com/okta/customer-detections/blob/master/detections/mismatch_between_source_and_response_okta_verify_push.yml) groups `system.push.send_factor_verify_push` events into two-second buckets before counting, which brings that back to one. Without that, your 5-in-10 threshold fires on that user's third attempt. Do the bucketing in your SIEM, or raise the threshold for users with more than one Okta Verify enrolment.

Number matching moves the denial signal to a new field. On `user.authentication.auth_via_mfa`, a plain push that the user denies carries `debugContext.debugData.pushOnlyResponseType` `OV_RESPONSE_DENY`, while a number challenge answered with the wrong number carries `debugContext.debugData.pushWithNumberChallengeResponseType` `OV_WITH_CHALLENGE_RESPONSE_INVALID`. Okta publishes both as [hunts](https://github.com/okta/customer-detections/blob/master/hunts/hunt_failed_number_challenge.yml). Once number matching is on, alert on the wrong-number value. A user who keeps picking the wrong number is often guessing at a prompt they didn't start.

Pushes the victim ignores show up as `auth_via_mfa` events with `outcome.result` `UNANSWERED` or `ABANDONED`. [Okta's MFA abandonment detection](https://github.com/okta/customer-detections/blob/master/detections/suspicious_mfa_abandonment.yml) counts them by `client.ipAddress` over an hour. It alerts on more than five for one user, on more than five users, and on any from a proxy. The multi-user case is a password spray that has reached the push stage, which a per-user count misses. Okta listed both outcomes as early access in April 2025.

## Testing the rule

Five denied pushes to one test user should raise a single alert from the correlation. Enrol the user in Okta Verify on one phone, start five sign-ins within ten minutes and deny each push. The first rule on this page should alert once too, because you denied all five.

With number matching on, a second run should give the same push count, while the denials move to the fields described above.

For the takeover rule, reset the factors of a test administrator, sign in as them, and grant a read-only admin role to a second test user.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Okta Suspicious Activity Reported by End-user](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_suspicious_activity_enduser_report.yml) | SigmaHQ/sigma | The user pressing "report suspicious activity" in an Okta security email |
| [Multifactor Authentication Denied](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_mfa_denies.yml) | SigmaHQ/sigma | The Entra ID equivalent, a sign-in with `MFA Denied` in `Status` |
| [Multifactor Authentication Interrupted](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_mfa_interrupted.yml) | SigmaHQ/sigma | Entra ID result codes 50074 and 500121, an attacker with the password stuck at MFA |
| [Okta FastPass Phishing Detection](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_fastpass_phishing_detection.yml) | SigmaHQ/sigma | FastPass refusing a phishing site, the adversary-in-the-middle case the push count misses |

## References

- [SigmaHQ: Okta MFA Reset or Deactivated](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml)
- [Splunk: Okta MFA Exhaustion Hunt](https://github.com/splunk/security_content/blob/develop/detections/application/okta_mfa_exhaustion_hunt.yml)
- [Splunk: Okta Mismatch Between Source and Response for Verify Push Request](https://github.com/splunk/security_content/blob/develop/detections/application/okta_mismatch_between_source_and_response_for_verify_push_request.yml)
- [Okta Security: Cross-tenant impersonation](https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection)
- [CISA: Scattered Spider](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a)
- [Microsoft: Entra audit log activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Okta: Event types](https://developer.okta.com/docs/reference/api/event-types/)
- [Sigma: Correlation rules](https://sigmahq.io/docs/meta/correlations.html)
- [ATT&CK T1621: Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/)
- [Okta: Hunt on failed number challenge](https://github.com/okta/customer-detections/blob/master/hunts/hunt_failed_number_challenge.yml)
- [Okta Security: Using Workflows to respond to anomalous push requests](https://sec.okta.com/articles/pushfatigueworkflows/)
- [ServiceNow Security Lab: Defeating MFA number challenges through phishing](https://securitylab.servicenow.com/research/2023-09-06-defeating-mfa-number-challenges/)
- [CISA: Implementing number matching in MFA applications](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf)
