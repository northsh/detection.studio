var e=`---
icon: github
title: GitHub
description: Stream the GitHub audit log before you need it, map its fields for Sigma, and alert when someone weakens the controls on your organisation.
badges: ["github", "audit log", "hardening", "filters"]
---

> [!TIP] Page summary
> - Turn on audit log streaming at the enterprise level, then turn on API request events and IP address disclosure. Streaming isn't retroactive, so an incident you find before it's on stays half investigated.
> - Keep the stream in your SIEM for a year or more. GitHub keeps web events for 180 days and Git events for seven.
> - Alert on every change that weakens 2FA, SSO, push protection, branch protection or Actions policy. SigmaHQ's push protection rule misses the repository-level switch, so use the fixed rule below.
> - Alert when the audit log stream is paused, changed or deleted.

If someone weakens a safeguard on your repository, GitHub's audit log can tell you who changed it. Check the settings that protect your code, the pipelines that build it and the secrets they use. Someone with an owner's session or a stolen token could ship code to production.

In March 2025, attackers compromised the popular third-party action tj-actions/changed-files. According to the CVE record, versions before 46 let attackers read secrets from Actions logs. Public repositories that ran the action printed secrets in build logs anyone could read. The settings below would have contained that exposure.

## Collecting the audit log

Organisation owners can read the audit log in the web interface on any plan. To collect it in a SIEM through the REST API, GraphQL API or streaming, you need GitHub Enterprise Cloud. Organisations on Free or Team will need to upgrade.

| Path | Web events | Git events | Limits |
| --- | --- | --- | --- |
| Web interface | 180 days, three months shown by default | No | Owners only, no API request events |
| JSON or CSV export | 180 days | JSON only, seven days | A manual download |
| REST API (\`/enterprises/{enterprise}/audit-log\` and the organisation endpoint) | 180 days | Seven days, with \`include=git\` or \`include=all\` | Returns three months unless you pass a \`created\` date |
| GraphQL API | 90 to 120 days | No | Use REST for Git events |
| Audit log streaming | Your SIEM's retention | Yes | Enterprise only, two streams at most, not retroactive |

Build on streaming. It sends audit and Git events for every organisation in the enterprise to Splunk, Azure Event Hubs, Azure Blob Storage, Amazon S3, Google Cloud Storage or Datadog. API request events, which record calls to security-relevant REST endpoints, only reach the stream, and only once you tick "Enable API Request Events". GitHub's org audit log page warns that without streaming, API request events and IP disclosure, your responders will have gaps in any incident.

A stream that stays paused or broken loses events, so alert on the stream's own events below and pair them with a [silent source alert](/docs/deeper/silent-hosts). A paused stream keeps a seven-day buffer and resumes from one week back. One paused for three weeks or more starts again from the current time. GitHub runs a health check every 24 hours and emails enterprise owners about a broken stream. The stream then has six days to be fixed before events drop. Don't rely on that email.

<Cards>
<Card href="/docs/coverage/telemetry#api-and-webhook-sources" title="API and webhook sources">Cursors, checkpoints and 429s when you poll an API.</Card>
</Cards>

## Audit log event triggers

| Property | Detail |
| --- | --- |
| Written when | A person, app or token changes an organization, repository or security setting, or runs a Git clone, fetch or push |
| Not written when | A push made in the web interface or through the REST or GraphQL API writes no Git event |
| Setting | None for web and Git events. \`api.request\` needs "Enable API Request Events" on an enterprise stream |

Merging a pull request in the browser writes \`pull_request.merge\` and no \`git.push\`. A rule on changes to a branch needs both. \`git.clone\`, \`git.fetch\` and \`git.push\` record Git protocol traffic, and a source code archive leaves as \`repo.download_zip\`. GitHub drops Git events after seven days, so a mass clone you spot on day eight is gone unless it was streamed.

Exclude automation on the three Git events by \`actor\` or \`programmatic_access_type\`. GitHub's event catalogue lists no \`actor_is_bot\` field on them. A stream can deliver an event twice, so count distinct \`_document_id\` values in a threshold rule.

<RulesReading source="github//audit" />

## Fields and the Sigma logsource

None of the pySigma backends ship a GitHub pipeline. Splunk gets the raw field names and Elastic needs a [pipeline](/docs/data-quality/field-mapping). SigmaHQ's GitHub rules use \`product: github\` and \`service: audit\`, and match on the \`action\` field. Elastic's GitHub integration writes to \`logs-github.audit-*\` and renames a few fields.

| GitHub field | Elastic field | Use it for |
| --- | --- | --- |
| \`action\` | \`event.action\` | The event, such as \`protected_branch.destroy\` |
| \`actor\` | \`user.name\` | The user or app that did it, with apps shown as \`name[bot]\` |
| \`actor_is_bot\` | \`github.actor_is_bot\` | Telling GitHub Apps from people |
| \`user\` | \`user.target.name\` | The account the action affected |
| \`actor_ip\`, \`actor_location.country_code\` | \`github.actor_ip\`, \`client.geo.country_iso_code\` | Where it came from, once IP disclosure is on |
| \`hashed_token\`, \`token_id\`, \`programmatic_access_type\` | \`github.hashed_token\`, \`github.token_id\`, \`github.programmatic_access_type\` | Which token made the call, and its type |
| \`repo\`, \`visibility\`, \`previous_visibility\` | \`github.repo\`, \`github.visibility\`, \`github.previous_visibility\` | Which repository, and whether it went public |

Search on \`hashed_token\` first when a token leaks. It returns every action that token took in one result set. Hash the token, then search for \`hashed_token:"VALUE"\`, with the quotes:

\`\`\`bash
echo -n TOKEN | openssl dgst -sha256 -binary | base64
\`\`\`

GitHub's own search skips Git events, so run the same search on your streamed copy. GitHub hides the IP for actions on public repositories, personal accounts and bot actions, so an empty \`actor_ip\` isn't suspicious by itself.

## Hardening controls and their events

Each action below tells you that someone turned a GitHub control off, with names taken from GitHub's audit log event catalogue. The controls come from GitHub's own security documentation and its Actions secure use reference, and CIS publishes a GitHub benchmark that covers most of them.

| Control | Actions that show it weakened |
| --- | --- |
| Require 2FA for members | \`org.disable_two_factor_requirement\`, \`business.disable_two_factor_requirement\`, \`business.clear_disallowed_two_factor_methods\` |
| SAML or OIDC single sign-on | \`org.disable_saml\`, \`business.disable_saml\`, \`business.disable_oidc\`, \`org.update_saml_provider_settings\` |
| IP allow list | \`ip_allow_list.disable\`, \`ip_allow_list.disable_for_installed_apps\`, \`ip_allow_list_entry.create\` |
| Approve fine-grained PATs and cap their lifetime | \`personal_access_token.auto_approve_grant_requests_disabled\`, \`personal_access_token.expiration_limit_unset\` |
| Restrict classic PATs | \`personal_access_token.access_restriction_disabled\` |
| OAuth app access restrictions | \`org.disable_oauth_app_restrictions\`, \`org.oauth_app_access_approved\` |
| Review GitHub App installs and permission changes | \`integration_installation.create\`, \`integration_installation.version_updated\`, \`integration_installation.repositories_added\` |
| Deploy keys and SSH keys | \`public_key.create\` (both share one action) |
| Branch protection and rulesets | \`protected_branch.destroy\`, \`protected_branch.policy_override\`, \`protected_branch.authorized_users_teams\`, \`repository_ruleset.update\`, \`repository_ruleset.destroy\` |
| \`GITHUB_TOKEN\` read-only by default | \`org.set_default_workflow_permissions\`, \`repo.set_default_workflow_permissions\`, \`org.set_workflow_permission_can_approve_pr\` |
| Allowed actions and fork pull request approvals | \`org.update_actions_settings\`, \`org.set_actions_fork_pr_approvals_policy\`, \`org.set_fork_pr_workflows_policy\` |
| Self-hosted runner groups limited to named repositories | \`org.runner_group_updated\`, \`org.runner_group_visiblity_updated\` (GitHub's spelling), \`repo.register_self_hosted_runner\` |
| Cloud credentials through OIDC, few stored secrets | \`org.create_actions_secret\`, \`org.update_actions_secret\`, \`repo.update_actions_secret\`, \`environment.update_actions_secret\` |
| Secret scanning and push protection | \`secret_scanning.disable\`, \`repository_secret_scanning.disable\`, the push protection actions in the rule below |
| Private repositories stay private | \`repo.access\` with \`visibility\` set to \`public\` |
| Logs leaving GitHub | \`audit_log_streaming.update\`, \`audit_log_streaming.destroy\` |

Pin third-party actions to a full commit SHA. GitHub's secure use reference says so, and it would have kept the moved tj-actions tag out of your builds. The audit log can't show a workflow pinned to a tag, so check pins in [CI](/docs/detection-as-code/deployment) with Scorecard's Pinned-Dependencies check instead.

## Hardening guides

Start with GitHub's own supply chain guides. They use the same setting names as the table above. Each recommendation then maps to an audit log action you can alert on. Use the CIS benchmark afterwards as the checklist for an audit, and Scorecard to check workflows across every repository.

<Cards>
<Card title="GitHub: Securing your end-to-end supply chain" icon="shield" href="https://github.com/github/docs/blob/main/content/code-security/tutorials/implement-supply-chain-best-practices/end-to-end-supply-chain-overview.md">Three guides covering accounts, code and builds. Read the builds guide first, as it covers attestations, immutable releases and locking build dependencies.</Card>
<Card title="GitHub: Secure use reference for Actions" icon="shield" href="https://github.com/github/docs/blob/main/content/actions/reference/security/secure-use.md">The Actions settings behind half the table above. Read the sections on script injection and third-party actions first.</Card>
<Card title="CIS: Software Supply Chain Security benchmark" icon="shield" href="https://www.cisecurity.org/benchmark/software-supply-chain-security">A GitHub edition of the benchmark, split into source code, build pipelines, dependencies, artifacts and deployment. Read the build pipelines section first.</Card>
<Card title="OpenSSF: Scorecard checks" icon="shield" href="https://github.com/ossf/scorecard/blob/main/docs/checks.md">Automated checks that score a repository's practices. Read Dangerous-Workflow, Token-Permissions and Pinned-Dependencies first, as they flag the workflow problems the audit log can't see.</Card>
<Card title="StepSecurity: Harden-Runner" icon="shield" href="https://github.com/step-security/harden-runner">An agent that monitors and restricts network egress from Actions runners. Read the section on blocking egress with a domain allowlist.</Card>
</Cards>

- Require code owner review in the default branch ruleset, and put \`CODEOWNERS\` in \`.github/\` with an owner for the file itself. An approval from any one code owner satisfies the rule, so keep owner teams small. See [About code owners](https://github.com/github/docs/blob/main/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md).
- Add the "Require signed commits" rule to protected branches. A collaborator who pushes an unsigned commit has to rebase and force push, so roll it out after signing is set up on developer machines. See [Available rules for rulesets](https://github.com/github/docs/blob/main/content/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets.md).
- Put production deploy secrets in an environment with required reviewers, "Prevent self-review" and a deployment branch limit. Jobs can read environment secrets only after those rules pass. See [Managing environments for deployment](https://github.com/github/docs/blob/main/content/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments.md).
- Generate artifact attestations in release workflows, which needs \`id-token: write\` and \`attestations: write\` on the job. GitHub signs them, so there's no signing key for an attacker to steal. See [Using artifact attestations](https://github.com/github/docs/blob/main/content/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations.md).
- Set the organisation's base permission to none or read, and grant write through teams. Members get read on public repositories by default, and a higher grant on one repository overrides the base. See [Setting base permissions](https://github.com/github/docs/blob/main/content/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/setting-base-permissions-for-an-organization.md).
- Run Harden-Runner with \`egress-policy: audit\` for a few weeks to build a baseline, then switch to a domain allowlist. A compromised action that sends secrets to its own server then fails to connect. See the [Harden-Runner README](https://github.com/step-security/harden-runner).

## Common rule failures

SigmaHQ's push protection rule lists the enterprise and organisation switches and the custom pattern events. The rule below is its detection as it ships.

\`\`\`sigma live exercise focus="6-14"
title: GitHub push protection disabled
logsource:
  product: github
  service: audit
detection:
  selection:
    action:
      - business_secret_scanning_custom_pattern_push_protection.disabled
      - business_secret_scanning_push_protection.disable
      - business_secret_scanning_push_protection.disabled_for_new_repos
      - org.secret_scanning_custom_pattern_push_protection_disabled
      - org.secret_scanning_push_protection_disable
      - org.secret_scanning_push_protection_new_repos_disable
      - repository_secret_scanning_custom_pattern_push_protection.disabled
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A repository admin turns off push protection on the payments service", "action": "repository_secret_scanning_push_protection.disable", "actor": "dev-lead", "actor_is_bot": false, "repo": "contoso/payments-api", "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An org owner adds a team to the push protection bypass list", "action": "org_secret_scanning_push_protection_bypass_list.add", "actor": "it-admin", "actor_is_bot": false, "org": "contoso", "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An org owner turns push protection off for the organisation", "action": "org.secret_scanning_push_protection_disable", "actor": "jane-doe", "actor_is_bot": false, "org": "contoso", "actor_ip": "198.51.100.10"},
  {"_expect": false, "_note": "A developer clones a repository", "action": "git.clone", "actor": "alice", "actor_is_bot": false, "repo": "contoso/web", "actor_ip": "198.51.100.42"}
]
\`\`\`
\`\`\`yaml pipeline target="esql"
name: GitHub in Elastic
priority: 100
transformations:
  - id: github_ecs
    type: field_name_mapping
    mapping:
      action: event.action
      actor: user.name
      actor_is_bot: github.actor_is_bot
      repo: github.repo
      actor_ip: github.actor_ip
postprocessing:
  - id: github_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-github.audit-*'
\`\`\`

Before reading on, try to make the first two events alert. Any repository admin can turn push protection off for one repository, and that's a separate action from the custom pattern one, while a bypass list addition leaves the setting on but lets a team push secrets past it.

## How to fix it

> [!SUCCESS]- Show the answer
> Add \`repository_secret_scanning_push_protection.disable\` and the two bypass list actions. The fixed rule now fires on your platform team's GitHub App too, if it manages security settings across repositories. Exclude it in a [filter file](/docs/filtering) by app name and \`actor_is_bot\`, so a person who signs in with a look-alike username still alerts.

\`\`\`sigma live focus="7-18"
title: GitHub push protection weakened
id: 3f7d2a8e-5b1c-4e9a-9c61-2d4b8f0a7e15
logsource:
  product: github
  service: audit
detection:
  selection:
    action:
      - business_secret_scanning_custom_pattern_push_protection.disabled
      - business_secret_scanning_push_protection.disable
      - business_secret_scanning_push_protection.disabled_for_new_repos
      - org.secret_scanning_custom_pattern_push_protection_disabled
      - org.secret_scanning_push_protection_disable
      - org.secret_scanning_push_protection_new_repos_disable
      - repository_secret_scanning_custom_pattern_push_protection.disabled
      - repository_secret_scanning_push_protection.disable
      - org_secret_scanning_push_protection_bypass_list.add
      - repository_secret_scanning_push_protection_bypass_list.add
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A repository admin turns off push protection on the payments service", "action": "repository_secret_scanning_push_protection.disable", "actor": "dev-lead", "actor_is_bot": false, "repo": "contoso/payments-api", "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An org owner adds a team to the push protection bypass list", "action": "org_secret_scanning_push_protection_bypass_list.add", "actor": "it-admin", "actor_is_bot": false, "org": "contoso", "actor_ip": "203.0.113.24"},
  {"_expect": false, "_note": "The platform team's GitHub App turns push protection off on an archived repository", "action": "repository_secret_scanning_push_protection.disable", "actor": "contoso-platform[bot]", "actor_is_bot": true, "repo": "contoso/legacy-site"},
  {"_expect": true, "_note": "A user named contoso-platform-bot does the same by hand", "action": "repository_secret_scanning_push_protection.disable", "actor": "contoso-platform-bot", "actor_is_bot": false, "repo": "contoso/payments-api", "actor_ip": "203.0.113.24"},
  {"_expect": false, "_note": "A developer clones a repository", "action": "git.clone", "actor": "alice", "actor_is_bot": false, "repo": "contoso/web", "actor_ip": "198.51.100.42"}
]
\`\`\`
\`\`\`yaml filter focus="8-11"
title: Push protection changes made by the platform team's GitHub App
logsource:
  product: github
  service: audit
filter:
  rules:
    - 3f7d2a8e-5b1c-4e9a-9c61-2d4b8f0a7e15 # GitHub push protection weakened
  platform_app:
    actor: contoso-platform[bot]
    actor_is_bot: true
  condition: not platform_app
\`\`\`

An enterprise owner can pause or delete the audit log stream before doing anything else, so give it a rule too. GitHub logs a pause as \`audit_log_streaming.update\`.

\`\`\`sigma live focus="7-10"
title: GitHub audit log stream changed or deleted
id: 8c2e4b91-7a3d-4f06-b5e8-1d9c6a2f4b73
logsource:
  product: github
  service: audit
detection:
  selection:
    action:
      - audit_log_streaming.update
      - audit_log_streaming.destroy
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An enterprise owner deletes the Splunk stream", "action": "audit_log_streaming.destroy", "actor": "it-admin", "actor_is_bot": false, "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An enterprise owner pauses the Event Hubs stream", "action": "audit_log_streaming.update", "actor": "jane-doe", "actor_is_bot": false, "actor_ip": "198.51.100.10"},
  {"_expect": false, "_note": "An owner runs the endpoint check", "action": "audit_log_streaming.check", "actor": "jane-doe", "actor_is_bot": false, "actor_ip": "198.51.100.10"}
]
\`\`\`

Poll the enterprise REST API as a second path for the stream's own events. This rule only fires if they reach you before the stream stops. Keep the silent source alert on the stream.

## Hunting tips

| Hunt | Search |
| --- | --- |
| Secrets handed to a job | \`workflows.prepared_workflow_job\` lists the secrets given to each job. A workflow that starts receiving a deploy secret it didn't get last month should be investigated, and it's the event you'd search after a compromised action |
| Push protection bypasses | \`secret_scanning_push_protection.bypass\` carries \`push_protection_bypass_reason\` and \`secret_type\`. Count bypasses per actor, and read every one marked as a false positive |
| Private repositories made public | \`repo.access\` where \`previous_visibility\` is \`private\` or \`internal\` and \`visibility\` is \`public\` |
| Mass clones | Count distinct \`repo\` values per \`hashed_token\` in \`git.clone\` events over an hour. Seven days in GitHub makes this a streaming-only hunt. [Credential sweeps](/docs/deeper/secrets-sweeps) shows the same distinct-count shape |
| Fine-grained PAT approval turned off | GitHub's catalogue describes \`personal_access_token.auto_approve_grant_requests_disabled\` as the event where tokens reach the organisation without approval, which reads backwards. Search both \`auto_approve\` actions and check the setting by hand |
| New deploy keys | \`public_key.create\` covers user SSH keys and repository deploy keys. A deploy key outlives the person who added it, so compare each new one against your deploy tooling |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Github High Risk Configuration Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_disable_high_risk_configuration.yml) | SigmaHQ/sigma | 2FA requirement, OAuth app restrictions and Advanced Security turned off |
| [Github Push Protection Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_push_protection_disabled.yml) | SigmaHQ/sigma | Enterprise, org and custom pattern push protection, without the repository switch |
| [Github Push Protection Bypass Detected](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_push_protection_bypass_detected.yml) | SigmaHQ/sigma | A secret pushed past push protection |
| [Github Secret Scanning Feature Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_secret_scanning_feature_disabled.yml) | SigmaHQ/sigma | Secret scanning turned off for the enterprise, new repositories or one repository |
| [Github Self Hosted Runner Changes Detected](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_self_hosted_runner_changes_detected.yml) | SigmaHQ/sigma | Runner group and runner registration changes, at low severity |
| [Github New Secret Created](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_new_secret_created.yml) | SigmaHQ/sigma | Actions and Codespaces secrets created at repo, org and environment level |
| [Github Outside Collaborator Detected](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_outside_collaborator_detected.yml) | SigmaHQ/sigma | Outside collaborators removed and project permissions changed. The separate new member rule covers additions |
| [GitHub Repository Pages Site Changed to Public](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_pages_site_changed_to_public.yml) | SigmaHQ/sigma | A Pages site made public, which can expose a private repository's content |
| [Github Repository/Organization Transferred](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_repo_or_org_transferred.yml) | SigmaHQ/sigma | Repositories or organisations moved out, and migrations created |
| [Github SSH Certificate Configuration Changed](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_ssh_certificate_config_changed.yml) | SigmaHQ/sigma | The SSH certificate requirement turned off, or a new certificate authority added |
| [Github Delete Action Invoked](https://github.com/SigmaHQ/sigma/blob/master/rules/application/github/audit/github_delete_action_invoked.yml) | SigmaHQ/sigma | Repositories, environments, projects and codespaces deleted |

## References

- [GitHub Docs: Streaming the audit log for your enterprise](https://github.com/github/docs/blob/main/content/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise.md)
- [GitHub Docs: Accessing the audit log for your enterprise](https://github.com/github/docs/blob/main/content/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/accessing-the-audit-log-for-your-enterprise.md)
- [GitHub Docs: Reviewing the audit log for your organization](https://github.com/github/docs/blob/main/content/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization.md)
- [GitHub Docs: Displaying IP addresses in the audit log](https://github.com/github/docs/blob/main/content/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/displaying-ip-addresses-in-the-audit-log-for-your-enterprise.md)
- [GitHub Docs: Audit log event catalogue for enterprises (JSON)](https://github.com/github/docs/blob/main/src/audit-logs/data/ghec/enterprise.json)
- [GitHub Docs: Secure use reference for GitHub Actions](https://github.com/github/docs/blob/main/content/actions/reference/security/secure-use.md)
- [CIS: Software Supply Chain Security benchmarks, including GitHub](https://www.cisecurity.org/benchmark/software-supply-chain-security)
- [NVD: CVE-2025-30066, tj-actions/changed-files](https://nvd.nist.gov/vuln/detail/CVE-2025-30066)
- [Elastic: GitHub audit integration ingest pipeline](https://github.com/elastic/integrations/blob/main/packages/github/data_stream/audit/elasticsearch/ingest_pipeline/default.yml)
- [SigmaHQ: GitHub audit rules](https://github.com/SigmaHQ/sigma/tree/master/rules/application/github/audit)
`;export{e as default};
//# sourceMappingURL=github-CYQ33Xkm.js.map