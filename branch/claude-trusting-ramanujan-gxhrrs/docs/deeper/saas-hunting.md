# Okta System Log hunts

> Convert SigmaHQ's Okta rules for Splunk, Elastic and Loki, and run the identity hunts that find token theft and new admins.

Source: https://detection.studio/docs/deeper/saas-hunting

> [!TIP] Do this
> 1. Collect Okta's System Log as described in [API and webhook sources](https://detection.studio/docs/coverage/telemetry#api-and-webhook-sources), and note which field names your collector keeps.
> 2. Convert SigmaHQ's rules under `rules/identity/okta` with `product: okta` and a pipeline for your collector.
> 3. Run the hunts below over 90 days before you schedule any of them.

Once your identity provider's logs arrive, they're where you'll see token theft, multi-factor authentication (MFA) resets and new admin roles. SigmaHQ ships rules for Okta's System Log under `rules/identity/okta`, and pySigma backends accept them with `product: okta`. The rule below is SigmaHQ's [MFA reset rule](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml), and [MFA push fatigue](https://detection.studio/docs/deeper/mfa-fatigue) shows the push bombing that often comes before it.

## Logs to collect

| Log | Setting |
| --- | --- |
| Okta System Log | [Polling or log streaming](https://detection.studio/docs/sources/okta#collecting-the-system-log) |

## Resetting a user's MFA

```sigma live focus="5-9"
title: Okta MFA reset or deactivated
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.mfa.factor.deactivate
      - user.mfa.factor.reset_all
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "The helpdesk account removes a user's MFA factor", "eventType": "user.mfa.factor.deactivate", "actor": {"alternateId": "helpdesk@example.com"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice starts a normal sign-in session", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
]
```
```yaml pipeline target="splunk" focus="7"
name: Okta in Splunk
priority: 100
transformations:
  - id: okta_sourcetype
    type: add_condition
    conditions:
      sourcetype: OktaIM2:log
```
```yaml pipeline target="esql" focus="7,14"
name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
      actor.alternateId: user.name
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-okta.system-*'
```

Notice how the collection path decides the field names. Splunk keeps Okta's `eventType`, Elastic renames it to `event.action`, and the Loki tab uses the built-in `loki_okta_system_log` [pipeline](https://detection.studio/docs/loki), which expects each event under an `event` key and prefixes every field with `event_`.

## First hunts in the System Log

If you're new to the Okta System Log, these are the hunts to run first. Each one is a SigmaHQ rule.

| Hunt | `eventType` |
| --- | --- |
| New API token | `system.api_token.create` |
| New identity provider, a common persistence trick | `system.idp.lifecycle.create` |
| Admin role granted | `user.account.privilege.grant`, `group.privilege.grant` |
| Sign-in through an anonymising proxy | `user.session.start` with `securityContext.isProxy: 'true'` |

Run them over 90 days before you schedule them. Most hits will be your own admins, and that list of accounts becomes the [filter](https://detection.studio/docs/filtering#filters-for-exclusions) you ship alongside the rules.

## Hunting tips

An Okta admin who wants to work unseen will turn off your log stream before anything else. Okta's own [log stream tampering](https://github.com/okta/customer-detections/blob/master/detections/log_stream_tampering.yml) detection matches every `eventType` that starts with `system.log_stream.lifecycle`, which covers creating, deactivating and deleting a stream. If your SIEM receives Okta through that stream, the deactivation may be the last event you get. You should pair the rule with a [silent source](https://detection.studio/docs/deeper/silent-hosts) check on the Okta index.

Okta binds admin sessions to the autonomous system number (ASN) they started from, and logs `security.session.detect_client_roaming` when one jumps mid-session, which is what a stolen Admin Console cookie replayed from the attacker's network looks like. Okta's [session binding](https://github.com/okta/customer-detections/blob/master/detections/user_denied_access_due_to_session_binding.yml) detection lists a VPN combined with a proxy agent such as Zscaler or Netskope as the usual false positive, so you'll want to filter on your proxy's ASN.

SigmaHQ's [Potential Okta Password in AlternateID Field](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_password_in_alternateid_field.yml) finds failed sign-ins whose username isn't an email address or a `0oa` service ID. Most hits are users who typed their password into the username box, and your SIEM now stores that password in plain text. You should treat each hit as a credential to reset, and check who can search the Okta index.

## Prevention and testing

Give the right to reset factors to a small service desk role, and require a phishing-resistant factor for the Admin Console. A stolen help desk password then can't reset anyone's MFA.

To test the rule, reset the factors of a test user in the Admin Console, or through the API with that user's ID.

```bash
curl -X POST -H "Authorization: SSWS $OKTA_TOKEN" \
  "https://contoso.okta.com/api/v1/users/$TEST_USER_ID/lifecycle/reset_factors"
```

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Okta Identity Provider Created](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_identity_provider_created.yml) | SigmaHQ/sigma | `system.idp.lifecycle.create`, the first step of cross-tenant impersonation |
| [Okta Admin Role Assigned to an User or Group](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_admin_role_assigned_to_user_or_group.yml) | SigmaHQ/sigma | Admin roles granted to a user or a whole group |
| [Okta New Admin Console Behaviours](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_new_behaviours_admin_console.yml) | SigmaHQ/sigma | Admin Console sign-ins that Okta's behaviour detection marks as new |
| [Okta FastPass Phishing Detection](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_fastpass_phishing_detection.yml) | SigmaHQ/sigma | FastPass refusing to sign in to a phishing proxy |
| [Okta API Token Created](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_api_token_created.yml) | SigmaHQ/sigma | New API tokens, a common way to keep access after a password reset |
| [Okta Policy Rule Modified or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_policy_rule_modified_or_deleted.yml) | SigmaHQ/sigma | Sign-on and MFA policy rules weakened or removed |
| [Multiple Administrator Privileges Revoked by One Actor](https://github.com/okta/customer-detections/blob/master/sigma/detections/multiple_admin_privileges_revoked.yml) | okta/customer-detections | A `value_count` correlation for one actor removing 3 or more admins in 6 hours |
| [Potential Okta Password in AlternateID Field](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_password_in_alternateid_field.yml) | SigmaHQ/sigma | Passwords typed into the username field and kept in your logs |

## References

- [SigmaHQ: Okta MFA Reset or Deactivated](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml)
- [SigmaHQ: Okta rules](https://github.com/SigmaHQ/sigma/tree/master/rules/identity/okta)
- [Okta: System Log event types](https://developer.okta.com/docs/reference/api/event-types/)
- [Okta Security: Cross-Tenant Impersonation, Prevention and Detection](https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection)
- [Obsidian Security: Behind the Breach, Cross-tenant Impersonation in Okta](https://www.obsidiansecurity.com/blog/behind-the-breach-cross-tenant-impersonation-in-okta)
- [Okta: Customer detection catalog](https://github.com/okta/customer-detections)
