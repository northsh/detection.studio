# MFA push fatigue

> Count Okta Verify pushes per user to catch push bombing, then follow it with the factor reset an attacker uses to keep the account.

Source: https://detection.studio/docs/deeper/mfa-fatigue

> [!TIP] Page summary
> - Count `system.push.send_factor_verify_push` events per user with a Sigma correlation rule, and alert at 5 pushes in 10 minutes.
> - Alert on any `user.mfa.factor.reset_all`, `user.mfa.factor.deactivate` or new factor enrolment that follows a burst of pushes.
> - Turn on number matching in Okta Verify. It turns a blind approval into a code the attacker has to relay, which is far harder.

Push bombing needs a valid password and patience. The attacker signs in as the victim over and over, and each attempt sends an Okta Verify push to the victim's phone. Sooner or later the victim taps Approve to make it stop, often at night or after a call from a fake help desk. Lapsus$ and Scattered Spider both used it against Okta and Microsoft tenants in 2022, and it still works anywhere that pushes carry no number challenge. ATT&CK files it as [T1621 Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/).

<Screenshot src="https://detection.studio/images/docs/mfa-fatigue/push-bombing.png" alt="A phone lock screen at 2:14 a.m. stacked with Okta Verify pushes asking Did you just try to sign in, each near 203.0.113.45, with Deny and Approve buttons and 11 more pushes collapsed below" caption="Each attacker sign-in puts one more push on Alice's lock screen, all from the same address. Without number matching, Approve asks nothing of her, so one tap at 2 a.m. hands over the session." />


The Okta System Log records each step under its own `eventType`. The field names below are Okta's own, and [Okta System Log hunts](https://detection.studio/docs/deeper/saas-hunting#resetting-a-users-mfa) shows how Splunk, Elastic and Loki rename them.

| Event type | Meaning |
| --- | --- |
| `system.push.send_factor_verify_push` | Okta sent a push to the user's device |
| `user.authentication.auth_via_mfa` | The outcome of an MFA challenge, with `outcome.result` `SUCCESS` or `FAILURE`, or `UNANSWERED` or `ABANDONED` once MFA abandonment reporting is on |
| `user.mfa.okta_verify.deny_push` | The user pressed Deny on a push, in Okta Classic Engine only, as used by Elastic's [MFA bombing rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/okta/credential_access_okta_mfa_bombing_via_push_notifications.toml) |
| `user.mfa.factor.reset_all`, `user.mfa.factor.deactivate` | Someone removed the user's factors |
| `user.account.report_suspicious_activity_by_enduser` | The user pressed "report suspicious activity" in an Okta security email |

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Okta System Log](https://detection.studio/docs/sources/okta#system-log-event-triggers) | A user signs in or verifies a factor, Okta evaluates a sign-on policy, or an admin or API token changes the org | [Polling or log streaming](https://detection.studio/docs/sources/okta#collecting-the-system-log) |

## Counting denials

Counting rejected pushes looks like the right rule, because a user who rejects five pushes is being harassed.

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

The two pushes get through, and they are most of the attack. A push that the user ignores times out and writes no `FAILURE` at all. A victim who silences their phone produces nothing for this rule to count until they finally approve. Before reading on, try to change the base rule so it counts the pushes that went out, whatever the user did with them.

## Counting pushes sent

> [!SUCCESS]- Show the answer
> Okta writes `system.push.send_factor_verify_push` for every push it sends, so when you count those per user, you measure the attack itself. Splunk's [Okta MFA Exhaustion Hunt](https://github.com/splunk/security_content/blob/develop/detections/application/okta_mfa_exhaustion_hunt.yml) and [Okta Mismatch Between Source and Response](https://github.com/splunk/security_content/blob/develop/detections/application/okta_mismatch_between_source_and_response_for_verify_push_request.yml) are built on the same event. Rejections stay out of the count, because every rejected push was already counted when Okta sent it. Adding them would let five pushes with three refusals score eight.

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

Okta's own admin tools can send a push on purpose, for example when a help desk agent verifies a caller's identity before a reset. If your service desk does that from a fixed address range, exclude it by `client.ipAddress` in a filter file on the base rule. Those pushes then stay out of the count.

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

Keep that range tight. An attacker on the service desk's network is who you want this rule to see. Tuning the threshold up for the desk's users beats excluding a whole office.

## The factor reset that follows

An attacker who gets one approval rarely stops there. The next move is to enrol their own phone or ask the help desk to reset the victim's factors, which turns a single approved push into lasting access. SigmaHQ's [Okta MFA Reset or Deactivated](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml) catches the reset on its own, and [Okta System Log hunts](https://detection.studio/docs/deeper/saas-hunting#resetting-a-users-mfa) runs it live. Its severity should rise to high whenever a push-bombing alert fired for the same user in the previous hour. When the service desk resets the factors, `actor.alternateId` holds the service desk account and the victim is in `target`, so join the push event's `actor` to the reset's `target` in a scheduled search or in your SIEM's [risk scoring](https://detection.studio/docs/baselining#scoring-anomalies-in-python).

## Severity and blind spots

The push count does nothing against an attacker who sends one push at 09:05, when the victim is expecting it. It also misses adversary-in-the-middle phishing that relays the number challenge in real time. Those show up as a successful sign-in from a new device and address, which is a different rule. Phishing-resistant factors such as FIDO2 security keys or Okta FastPass with phishing resistance stop both attacks, so push for that change before tuning this rule further.

## Hunting tips

Okta sends each push to every push-capable device the user has enrolled. [Okta's own mismatch detection](https://github.com/okta/customer-detections/blob/master/detections/mismatch_between_source_and_response_okta_verify_push.yml) groups `system.push.send_factor_verify_push` events into two-second buckets before counting, so a user with a phone and a tablet counts once per sign-in. Without that, your 5-in-10 threshold fires on that user's third attempt. Do the bucketing in your SIEM, or raise the threshold for users with more than one Okta Verify enrolment.

Number matching moves the denial signal to a new field. On `user.authentication.auth_via_mfa`, a plain push that the user denies carries `debugContext.debugData.pushOnlyResponseType` `OV_RESPONSE_DENY`, while a number challenge answered with the wrong number carries `debugContext.debugData.pushWithNumberChallengeResponseType` `OV_WITH_CHALLENGE_RESPONSE_INVALID`. Okta publishes both as [hunts](https://github.com/okta/customer-detections/blob/master/hunts/hunt_failed_number_challenge.yml). Once number matching is on, alert on the wrong-number value, as a user who keeps picking the wrong number is often guessing at a prompt they didn't start.

Pushes the victim ignores show up too. [Okta's MFA abandonment detection](https://github.com/okta/customer-detections/blob/master/detections/suspicious_mfa_abandonment.yml) counts `auth_via_mfa` events with `outcome.result` `UNANSWERED` or `ABANDONED` by `client.ipAddress` over an hour. It alerts on more than five for one user, on more than five users, and on any from a proxy. The multi-user case is a password spray that has reached the push stage, which a per-user count misses. Okta listed both outcomes as early access in April 2025.

## Testing the rule

Enrol a test user in Okta Verify on one phone. Start five sign-ins within ten minutes and deny each push. The correlation should alert once for that user. So should the first rule on this page, because you denied all five.

Run it again with number matching on. The push count should stay the same, while the denials move to the fields described above.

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
- [Okta: Event types](https://developer.okta.com/docs/reference/api/event-types/)
- [Sigma: Correlation rules](https://sigmahq.io/docs/meta/correlations.html)
- [ATT&CK T1621: Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/)
- [Okta: Hunt on failed number challenge](https://github.com/okta/customer-detections/blob/master/hunts/hunt_failed_number_challenge.yml)
- [Okta Security: Using Workflows to respond to anomalous push requests](https://sec.okta.com/articles/pushfatigueworkflows/)
- [ServiceNow Security Lab: Defeating MFA number challenges through phishing](https://securitylab.servicenow.com/research/2023-09-06-defeating-mfa-number-challenges/)
- [CISA: Implementing number matching in MFA applications](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf)
