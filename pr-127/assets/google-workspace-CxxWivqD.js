var e=`---
icon: google
title: Google Workspace
description: Pull the Workspace Reports API into your SIEM with the lag in mind, map its fields for Sigma, and alert when someone weakens 2SV, app access, sharing or mail settings.
badges: ["google workspace", "Reports API", "hardening", "filters"]
---

> [!TIP] Page summary
> - Collect the \`admin\`, \`login\`, \`token\`, \`saml\`, \`groups\`, \`user_accounts\`, \`drive\` and \`mobile\` applications from the Reports API, and set each rule's look-back to cover Google's publishing lag, not your polling interval.
> - Alert on \`ASSIGN_ROLE\` as well as \`GRANT_ADMIN_PRIVILEGE\`. SigmaHQ's admin privilege rule misses the event the current Admin console writes, so use the fixed rule below.
> - Alert on every change to 2-Step Verification enforcement, allowed 2SV methods, less secure app access and third-party app trust.
> - Keep your SIEM copy for at least a year. CISA's SCuBA baseline asks for 3 months searchable and 12 months retrievable, which is longer than Google keeps the audit log.

A single Google Workspace super admin often controls sign-ins, mail and file storage. If you already monitor Microsoft 365 or [Okta](/docs/sources/okta), you'll recognise the risks. Someone might phish an admin, grant an OAuth app access to mail or set a forwarding address that copies every message out. Look for the corresponding named events in the Reports API.

## Collecting the Reports API

Compare the four ways to collect Workspace audit events against the actions your rules need to see, how long you can wait for records to arrive and who pays for storage.

| Path | Coverage | Limits |
| --- | --- | --- |
| Admin console, Reporting, Audit and investigation | Every application, searchable by hand | No alerting, and it holds what Google retains, nothing more |
| Reports API polling (\`activities.list\` per application) | Every application, one call per \`applicationName\` | Events appear minutes to hours after they happen, so you poll behind the clock |
| Sharing with Google Cloud (Cloud Logging) | Admin, Enterprise Groups, Login, OAuth Token and SAML audit logs | Shared logs follow your Cloud Logging bucket's retention and cost, and you still need a sink to reach your SIEM |
| BigQuery export | Activity logs and usage reports written to a dataset you own | Only on some Workspace editions, and you pay BigQuery storage and query costs |

Poll the Reports API with your SIEM's integration and treat it as your source of truth. Splunk's Add-on for Google Workspace (Splunkbase app 5556) writes sourcetypes such as \`gws:reports:login\`. Elastic's integration writes one data stream per application, such as \`logs-google_workspace.admin-*\`. Give the integration a service account with domain-wide delegation for the read-only reports scope and nothing else, and record its client ID. An attacker who adds scopes to it shows up as \`AUTHORIZE_API_CLIENT_ACCESS\` (see the hardening table).

Google publishes Workspace events late. Elastic's detection rules warn of lag "ranging from minutes up to 3 days". The delay depends on the application. Elastic's integration holds back every request window by its \`Lag Time\` setting, 2 hours by default, and collects newer events on a later run. Your rules need the same allowance. Elastic's own Workspace rules run every 10 minutes over a 130-minute window, so copy that shape and read [Late events](/docs/time#late-events) before you shorten it.

<Cards>
<Card href="/docs/coverage/telemetry#api-and-webhook-sources" title="API and webhook sources">Cursors, checkpoints and 429s when you poll an API.</Card>
</Cards>

Your incident responders will rely on the SIEM copy. Google's help centre lists most audit events as kept for about six months, which you can't change and which is shorter than CISA's 12-month requirement.

## Admin audit event triggers

| Property | Detail |
| --- | --- |
| Written when | An administrator changes a user, role, group or service setting in the Google Admin console |
| Not written when | A user signs in or changes their own account, or someone edits a group outside the Admin console |
| Setting | Recorded for all Workspace customers. Cloud Logging needs data sharing with Google Cloud turned on |

The Reports API application that records a change decides which rule sees it. Turning off the 2-Step Verification requirement for the domain is an \`admin\` event, and a user turning off their own is \`2sv_disable\` in \`login\`. The \`login\` log also holds failed sign-ins, login challenges and \`email_forwarding_out_of_domain\`. A group edited at groups.google.com goes to the Enterprise Groups log, so cover both logs when you alert on group settings.

A login event doesn't record which app the user signed in to. Sign-ins to SAML apps, failed ones included, are in the \`saml\` log, usually within an hour.

<RulesReading source="gcp//google_workspace.admin" />

## Fields and the Sigma logsource

SigmaHQ's Workspace rules don't agree on field names. You'll need to fix that in a [pipeline](/docs/data-quality/field-mapping) before any of them match. They use \`product: gcp\` with \`service: google_workspace.admin\` or \`service: google_workspace.login\`:

- The admin rules use flat names: \`eventName\`, plus each event parameter in lower case, such as \`new_value\` and \`setting_name\`.
- The login rules use the Cloud Logging shape, \`protoPayload.metadata.event.eventName\`, as they were written against logs shared into Google Cloud.

Your collector has to flatten Workspace event parameters. Sigma can't match a value inside the list the Reports API returns. Each entry in that list is a pair such as \`{"name": "NEW_VALUE", "value": "false"}\`. Elastic's integration flattens them. Splunk's add-on keeps the Reports API names and puts every parameter value in the multivalue \`event.parameters{}.value\`, so plan on \`spath\` or a calculated field there.

| Reports API field | Elastic field | Use it for |
| --- | --- | --- |
| \`events[].name\` | \`event.action\` | The action, such as \`ASSIGN_ROLE\` |
| \`id.applicationName\` | \`data_stream.dataset\` (\`google_workspace.admin\`) | Which Reports API application wrote it |
| \`actor.email\` | \`source.user.email\` | The admin or user who did it |
| \`ipAddress\` | \`source.ip\` | Where the request came from |
| Parameter \`ROLE_NAME\` | \`google_workspace.admin.role.name\` | The role granted. \`_SEED_ADMIN_ROLE\` is super admin, a name to confirm in your own log |
| Parameters \`NEW_VALUE\`, \`OLD_VALUE\` | \`google_workspace.admin.new_value\`, \`.old_value\` | The setting before and after |
| Parameter \`SETTING_NAME\` | \`google_workspace.admin.setting.name\` | Which setting changed |

## Hardening controls and their events

The event names below show you when someone weakens a Workspace control. Each comes from the Reports API's \`admin\` application unless the cell names another, such as \`login\`, \`token\` or \`drive\`. The controls come from CISA's Secure Cloud Business Applications (SCuBA) baselines for Google Workspace.

| Control | Event names that show it weakened |
| --- | --- |
| Phishing-resistant MFA for all users, no SMS or voice (GWS.COMMONCONTROLS.1.1, 1.3) | \`ENFORCE_STRONG_AUTHENTICATION\` or \`ALLOW_STRONG_AUTHENTICATION\` with \`NEW_VALUE\` \`false\`, \`CHANGE_ALLOWED_TWO_STEP_VERIFICATION_METHODS\`, \`CHANGE_TWO_STEP_VERIFICATION_ENROLLMENT_PERIOD_DURATION\` |
| Per-user 2SV and security keys stay enrolled | \`UNENROLL_USER_FROM_STRONG_AUTH\`, \`REVOKE_SECURITY_KEY\`, \`GENERATE_2SV_SCRATCH_CODES\` (admin), \`2sv_disable\`, \`passkey_removed\`, \`titanium_unenroll\` (login, Advanced Protection) |
| Two to eight super admins (GWS.COMMONCONTROLS.6.2) | \`ASSIGN_ROLE\` with \`ROLE_NAME\` \`_SEED_ADMIN_ROLE\`, \`GRANT_ADMIN_PRIVILEGE\`, \`ADD_PRIVILEGE\`, \`UPDATE_ROLE\` |
| Third-party apps restricted by app access control (GWS.COMMONCONTROLS.10.1, 10.4) | \`CHANGE_UNCONFIGURED_APPS_ACCESS\`, \`ADD_TO_TRUSTED_OAUTH2_APPS\`, \`TRUST_DOMAIN_OWNED_OAUTH2_APPS\`, \`TOGGLE_OAUTH_ACCESS_TO_ALL_APIS\`, and \`authorize\` in the \`token\` application for each grant |
| Domain-wide delegation granted only to clients you know | \`AUTHORIZE_API_CLIENT_ACCESS\` |
| Less secure apps blocked (GWS.COMMONCONTROLS.10.5) | \`WEAK_PROGRAMMATIC_LOGIN_SETTINGS_CHANGED\`, and \`suspicious_login_less_secure_app\` in \`login\` |
| SSO profile untouched | \`TOGGLE_SSO_ENABLED\`, \`CHANGE_SSO_SETTINGS\` |
| Drive sharing restricted to allowlisted domains (GWS.DRIVEDOCS.1.1, 1.5) | \`CHANGE_DOCS_SETTING\` (admin), \`change_document_visibility\` to \`people_with_link\` or \`public_on_the_web\` (drive) |
| Automatic forwarding and mail delegation off (GWS.GMAIL.11.1, 1.1) | \`CHANGE_EMAIL_SETTING\`, \`CHANGE_GMAIL_SETTING\` (admin), \`email_forwarding_out_of_domain\` (login) |
| POP and IMAP off (GWS.GMAIL.9.1) | \`CHANGE_EMAIL_SETTING\` |

Page on every \`AUTHORIZE_API_CLIENT_ACCESS\`. A client with domain-wide delegation can act as any user in the tenant for the scopes it holds, without that user's password or 2SV. That makes it the Workspace version of a [golden SAML](/docs/deeper/golden-saml) certificate. The \`token\` application's \`authorize\` event carries the same \`client_id\`, \`app_name\` and scope list.

<Cards>
<Card href="/docs/deeper/oauth-consent">OAuth apps granted by users. Written for Entra ID, and the method carries over.</Card>
</Cards>

## Hardening guides

Start from CISA's SCuBA baselines. Each policy names the Admin console path and the ScubaGoggles tool checks your tenant against it. You get a list of settings to alert on as well as a list to fix. Use Google's checklist to fill the gaps for Chrome, Calendar and Chat, and the CIS benchmark if your auditors already score you against CIS.

<Cards>
<Card title="CISA: SCuBA Common Controls" icon="shield" href="https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/commoncontrols.md">The baseline behind the table above, with Gmail, Drive and Groups baselines alongside it. Read sections 1, 6 and 10 first, as they cover 2SV, super admins and third-party app access.</Card>
<Card title="Google: Security checklist for 100+ users" icon="shield" href="https://knowledge.workspace.google.com/admin/security/security-checklist-for-medium-and-large-businesses-100-users">Google's own list for accounts, apps, sharing, Chrome and devices. The Accounts section lists the admin email alerts to switch on before anything reaches your SIEM.</Card>
<Card title="CIS: Google Workspace Foundations" icon="shield" href="https://www.cisecurity.org/benchmark/google_workspace">The CIS benchmark, a free PDF for non-commercial use, covering directory, apps, security, reporting and rules settings. Read the Reporting and Rules sections first.</Card>
<Card title="Google: Govern Apps Script projects" icon="shield" href="https://developers.google.com/apps-script/guides/admin/project-governance">How admins find, audit and shut down Apps Script projects in the tenant. Read the part on Cloud projects, as deleting one stops the script it belongs to.</Card>
</Cards>

Six Workspace settings outside the table above also change what your rules see:

- Turn on Context-Aware Access under Security, Access and data control, Context-Aware Access, and apply device or network access levels to admin sessions. The [SCuBA Context-Aware Access policy](https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/commoncontrols.md#2-context-aware-access) covers the options, and SigmaHQ's access level rule fires when someone edits them.
- Set post-SSO verification under Security, Authentication, Login challenges, so Google applies 2SV and suspicious sign-in checks to users who arrive from your identity provider. The [SCuBA login challenges policy](https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/commoncontrols.md#3-login-challenges) notes that SSO users skip your 2SV policy without it.
- Cap web sessions at 12 hours under Security, Access and data control, Google session control. A stolen session cookie then expires within a working day, per the [SCuBA session duration policy](https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/commoncontrols.md#4-user-session-duration).
- Enrol super admins in the Advanced Protection Program under Security, Authentication, Advanced Protection Program. The [SCuBA Advanced Protection policy](https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/commoncontrols.md#9-gws-advanced-protection-program) requires it for privileged accounts, and a \`titanium_unenroll\` for a super admin should then page you.
- Switch on the system-defined rules under Rules, with Send to alert center set, and pull the alerts into your SIEM through the [Alert Center API](https://developers.google.com/admin-sdk/alertcenter/guides/). SCuBA lists the rules to enable, and some of them, such as leaked password and device compromised, come from Google's own detections.
- Turn Apps Script off for organisational units that don't need it, and block high-risk Gmail and Drive scopes for scripts you haven't trusted. A script a user authorises with Gmail scopes can read and send that user's mail, so follow Google's guide to [monitor and restrict Apps Script data access](https://developers.google.com/apps-script/guides/admin/monitor-restrict-oauth-scopes).

## Common rule failures

SigmaHQ's "Google Workspace User Granted Admin Privileges" rule looks for the two older privilege events. The rule below is that rule as it ships.

\`\`\`sigma live exercise focus="6-10"
title: Google Workspace user granted admin privileges
logsource:
  product: gcp
  service: google_workspace.admin
detection:
  selection:
    eventService: admin.googleapis.com
    eventName:
      - GRANT_DELEGATED_ADMIN_PRIVILEGES
      - GRANT_ADMIN_PRIVILEGE
  condition: selection
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A phished admin makes a second account super admin", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_SEED_ADMIN_ROLE", "actor": {"email": "it-admin@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": true, "_note": "The same admin grants the User Management Admin role", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_USER_MANAGEMENT_ADMIN_ROLE", "actor": {"email": "it-admin@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": true, "_note": "An older-style privilege grant", "eventService": "admin.googleapis.com", "eventName": "GRANT_ADMIN_PRIVILEGE", "actor": {"email": "jane.doe@example.com"}, "ipAddress": "198.51.100.10"},
  {"_expect": false, "_note": "An admin renames a group", "eventService": "admin.googleapis.com", "eventName": "CHANGE_GROUP_NAME", "actor": {"email": "jane.doe@example.com"}, "ipAddress": "198.51.100.10"}
]
\`\`\`
\`\`\`yaml pipeline target="esql"
name: Google Workspace admin in Elastic
priority: 100
transformations:
  - id: drop_event_service
    type: drop_detection_item
    field_name_conditions:
      - type: include_fields
        fields:
          - eventService
  - id: gws_ecs
    type: field_name_mapping
    mapping:
      eventName: event.action
      role_name: google_workspace.admin.role.name
      actor.email: source.user.email
      ipAddress: source.ip
postprocessing:
  - id: gws_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-google_workspace.admin-*'
\`\`\`

Before reading on, try to make the two \`ASSIGN_ROLE\` events alert. Assigning a role from the Admin console's Admin roles page writes \`ASSIGN_ROLE\`, with the role in \`ROLE_NAME\`. Both Elastic's and Datadog's Workspace rules look for that event. The pipeline drops \`eventService\`, as Elastic stores the application in \`data_stream.dataset\` and the \`from\` clause already picks it.

## How to fix it

> [!SUCCESS]- Show the answer
> Add \`ASSIGN_ROLE\` to the list. Your provisioning tool will then alert each time it gives a help desk hire the User Management Admin role. Exclude that account in a [filter file](/docs/filtering). Keep super admin out of the exclusion, as CISA's baseline caps super admins at eight, and every new one should page you, whoever made the change.

\`\`\`sigma live focus="8-12"
title: Google Workspace admin role granted
id: 3f6f0f5e-8c1d-4b8e-9a43-2d6b7c0e5a11
logsource:
  product: gcp
  service: google_workspace.admin
detection:
  selection:
    eventService: admin.googleapis.com
    eventName:
      - GRANT_DELEGATED_ADMIN_PRIVILEGES
      - GRANT_ADMIN_PRIVILEGE
      - ASSIGN_ROLE
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A phished admin makes a second account super admin", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_SEED_ADMIN_ROLE", "actor": {"email": "it-admin@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": false, "_note": "The provisioning account gives a new help desk hire the User Management Admin role", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_USER_MANAGEMENT_ADMIN_ROLE", "actor": {"email": "svc-provisioning@example.com"}, "ipAddress": "198.51.100.7"},
  {"_expect": true, "_note": "Someone uses the provisioning account to create a super admin", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_SEED_ADMIN_ROLE", "actor": {"email": "svc-provisioning@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": false, "_note": "An admin renames a group", "eventService": "admin.googleapis.com", "eventName": "CHANGE_GROUP_NAME", "actor": {"email": "jane.doe@example.com"}, "ipAddress": "198.51.100.10"}
]
\`\`\`
\`\`\`yaml filter focus="8-12"
title: Help desk roles assigned by the provisioning account
logsource:
  product: gcp
  service: google_workspace.admin
filter:
  rules:
    - 3f6f0f5e-8c1d-4b8e-9a43-2d6b7c0e5a11 # Google Workspace admin role granted
  provisioning:
    actor.email: svc-provisioning@example.com
  super_admin:
    role_name: _SEED_ADMIN_ROLE
  condition: not (provisioning and not super_admin)
\`\`\`
\`\`\`yaml pipeline target="esql"
name: Google Workspace admin in Elastic
priority: 100
transformations:
  - id: drop_event_service
    type: drop_detection_item
    field_name_conditions:
      - type: include_fields
        fields:
          - eventService
  - id: gws_ecs
    type: field_name_mapping
    mapping:
      eventName: event.action
      role_name: google_workspace.admin.role.name
      actor.email: source.user.email
      ipAddress: source.ip
postprocessing:
  - id: gws_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-google_workspace.admin-*'
\`\`\`

SigmaHQ's "Google Workspace MFA Disabled" rule stays silent when an attacker moves your admins from security keys only to "any method". That change keeps 2SV switched on and writes \`CHANGE_ALLOWED_TWO_STEP_VERIFICATION_METHODS\`, which the rule misses. It matches \`new_value: 'false'\` on \`ENFORCE_STRONG_AUTHENTICATION\`, and needs a collector that flattens parameters.

## Hunting tips

| Hunt | Search |
| --- | --- |
| New domain-wide delegation | Every \`AUTHORIZE_API_CLIENT_ACCESS\` in the last year, with its client ID and scopes. Compare the list with the integrations you run, and expect it to be short |
| OAuth grants with mail scopes | \`token\` application \`authorize\` events whose scopes include \`https://mail.google.com/\` or \`gmail.\`, grouped by \`client_id\`. A client seen for one or two users is the one to read first |
| Admin activity from a new network | Group \`admin\` events by \`actor.email\` and \`ipAddress\`. An admin who signs in from a new AS number and then changes a role or 2SV setting in the same hour is the pattern behind most tenant takeovers |
| Forwarding after a suspicious sign-in | \`suspicious_login\` or \`login_challenge\` failures followed by \`email_forwarding_out_of_domain\` for the same user. [Malicious inbox rules](/docs/deeper/inbox-rules) covers the same pattern in Microsoft 365 |
| Government-backed attack warnings | \`gov_attack_warning\` in \`login\`. It's rare, so call the user about every one |
| Silent collection | No \`admin\` or \`login\` events for longer than your lag allowance. Pair it with a [silent source alert](/docs/deeper/silent-hosts), and don't set the threshold below Google's lag or it'll page you every day |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Google Workspace User Granted Admin Privileges](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/admin/gcp_gworkspace_user_granted_admin_privileges.yml) | SigmaHQ/sigma | \`GRANT_ADMIN_PRIVILEGE\` and \`GRANT_DELEGATED_ADMIN_PRIVILEGES\`, without \`ASSIGN_ROLE\` |
| [Google Workspace MFA Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/admin/gcp_gworkspace_mfa_disabled.yml) | SigmaHQ/sigma | 2SV enforcement set to \`false\`, without method or enrollment period changes |
| [Google Workspace Granted Domain API Access](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/admin/gcp_gworkspace_granted_domain_api_access.yml) | SigmaHQ/sigma | Domain-wide delegation granted with \`AUTHORIZE_API_CLIENT_ACCESS\` |
| [Google Workspace Role Modified or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/admin/gcp_gworkspace_role_modified_or_deleted.yml) | SigmaHQ/sigma | \`DELETE_ROLE\`, \`RENAME_ROLE\` and \`UPDATE_ROLE\` on admin roles |
| [Google Workspace Role Privilege Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/admin/gcp_gworkspace_role_privilege_deleted.yml) | SigmaHQ/sigma | Privileges removed from a role with \`REMOVE_PRIVILEGE\` |
| [Google Workspace Application Access Level Modified](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/admin/gcp_gworkspace_application_access_levels_modified.yml) | SigmaHQ/sigma | Context-aware access levels changed through \`CHANGE_APPLICATION_SETTING\` |
| [Google Workspace Application Removed](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/admin/gcp_gworkspace_application_removed.yml) | SigmaHQ/sigma | Applications removed from the tenant or its allowlist |
| [Google Workspace Out Of Domain Email Forwarding](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/login/gcp_gworkspace_out_of_domain_email_forwarding.yml) | SigmaHQ/sigma | \`email_forwarding_out_of_domain\`, in the Cloud Logging field shape |
| [Suspicious Login Activity Classified By Google](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/login/gcp_gworkspace_suspicious_login.yml) | SigmaHQ/sigma | Google's own suspicious sign-in verdicts, less secure apps included |
| [Google Workspace Government Attack Warning](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/gcp/gworkspace/login/gcp_gworkspace_govattack.yml) | SigmaHQ/sigma | \`gov_attack_warning\` sent to a user |

## References

- [CISA: ScubaGoggles Common Controls baseline for Google Workspace](https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/commoncontrols.md)
- [CISA: ScubaGoggles Gmail baseline](https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/gmail.md)
- [CISA: ScubaGoggles Drive and Docs baseline](https://github.com/cisagov/ScubaGoggles/blob/main/scubagoggles/baselines/drive.md)
- [Google Workspace Admin Help: Data retention and lag times](https://knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times)
- [Google Workspace Admin Help: Share data with Google Cloud services](https://support.google.com/a/answer/9320190)
- [Google Cloud: Audit logs for Google Workspace](https://docs.cloud.google.com/logging/docs/audit/gsuite-audit-logging)
- [Elastic: Google Workspace integration](https://github.com/elastic/integrations/blob/main/packages/google_workspace/docs/README.md)
- [Elastic: Google Workspace admin ingest pipeline](https://github.com/elastic/integrations/blob/main/packages/google_workspace/data_stream/admin/elasticsearch/ingest_pipeline/default.yml)
- [Elastic: Google Workspace Admin Role Assigned to a User](https://github.com/elastic/detection-rules/blob/main/rules/integrations/google_workspace/persistence_google_workspace_admin_role_assigned_to_user.toml)
- [Elastic: Google Workspace MFA Enforcement Disabled](https://github.com/elastic/detection-rules/blob/main/rules/integrations/google_workspace/impact_google_workspace_mfa_enforcement_disabled.toml)
- [Datadog: Google Workspace user assigned super administrative role](https://docs.datadoghq.com/ja/security/default_rules/gsuite-user-added-super-admin)
- [Splunk: Google Workspace data source](https://github.com/splunk/security_content/blob/develop/data_sources/google_workspace.yml)
- [SigmaHQ: Google Workspace rules](https://github.com/SigmaHQ/sigma/tree/master/rules/cloud/gcp/gworkspace)
`;export{e as default};
//# sourceMappingURL=google-workspace-CxxWivqD.js.map