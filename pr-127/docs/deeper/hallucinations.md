# Hallucination tells

> Catch attackers who act on guesses, from logons for made-up accounts to queries for missing tables.

Source: https://detection.studio/docs/deeper/hallucinations

> [!TIP] Page summary
> Alert on failures that someone with real knowledge of your environment wouldn't produce. Start with event 4776 and status `0xC0000064` for account names that look guessed (`administrator2`, `svc_sql`, `root`). Put your own naming convention in a filter file so stale configurations drop out. Add PostgreSQL `42P01` errors for tables with credential-shaped names.

If you see failed logons for accounts that don't exist, look at the names someone tried. An LLM agent may guess where a human intruder would check first, and each wrong guess leaves an error in a log. Anthropic's November 2025 report on an AI-orchestrated espionage campaign says Claude "occasionally hallucinated credentials".

Neither Anthropic nor Sysdig publishes detections for these errors in the reports discussed here. The rules below are original to this handbook.

These errors sit high on the [Pyramid of Pain](https://detection.studio/docs/behaviour). An attacker can change tools and infrastructure in minutes, but learning your environment takes time and leaves traces of its own.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4776](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776) | A computer checks an NTLM logon, successful or not, against an account it holds | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Credential Validation" for success and failure |
| [PostgreSQL server log](https://detection.studio/docs/sources/servers#postgresql-server-log) | A statement raises an error, or a message reaches the `log_min_messages` level | The server's log, [forwarded over syslog](https://detection.studio/docs/coverage/telemetry#syslog-and-appliances). Failed statements are in it by default. |

## Logons for made-up accounts

On a domain controller, event 4776 records NTLM credential validation, and `Status` `0xC0000064` means the user name doesn't exist. An attempt over Kerberos leaves event 4768 with `Status` `0x6` instead. The rule below doesn't read it. Splunk's [ESCU rule](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_multiple_invalid_users_failed_to_authenticate_using_ntlm.yml) uses the same code and calls it "non-existent usernames". The [password spraying](https://detection.studio/docs/deeper/spraying) page counts these per source. This page asks a different question: does the name itself look like a guess?

The rule below alerts on every logon for a missing account.

```sigma live exercise targets="splunk,esql,esql@ecs_windows" focus="6-9"
title: Logon for a non-existent account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4776
    Status: '0xc0000064'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "guessed default admin", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "administrator2", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "guessed service account", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc_sql", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "Linux habit on Windows", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "root", "Workstation": "WS-0417"},
  {"_expect": false, "_note": "user typo", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "jsmtih", "Workstation": "WS-0233"},
  {"_expect": false, "_note": "deleted account in an old scheduled task", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc-backup", "Workstation": "APP-02"}
]
```

The rule matches all five, and two of them are noise. Typos happen on every login screen, and decommissioned service accounts linger in scheduled tasks and connection strings for years.

Before reading on, try to change the rule so it only fires for names an outsider would guess. Use the naming convention of the domain, where service accounts are `svc-<app>` and admin accounts are `adm-<user>`.

## Guessed names, minus your convention

> [!SUCCESS]- Show the answer
> List the name shapes that guessers try first, then filter out the names that follow your own convention. The rule covers default administrator names with digits appended, underscore service accounts, database logins, and `root`. The [filter file](https://detection.studio/docs/filtering) drops your own names. A missing `svc-backup` is a stale configuration that belongs in the account hygiene queue.

```sigma live targets="splunk,esql,esql@ecs_windows" focus="10-22"
title: Logon for a guessed account name
id: ef94c902-2110-40a8-907b-f6a563c7b151
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4776
    Status: '0xc0000064'
  guessed:
    - TargetUserName|startswith:
        - 'admin'
        - 'svc'
        - 'sql'
        - 'backup'
    - TargetUserName:
        - 'root'
        - 'sa'
        - 'postgres'
        - 'oracle'
        - 'test'
  condition: selection and guessed
level: high
```
```json events
[
  {"_expect": true, "_note": "guessed default admin", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "administrator2", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "guessed service account", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc_sql", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "guessed database login", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "sqladmin", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "Linux habit on Windows", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "root", "Workstation": "WS-0417"},
  {"_expect": false, "_note": "user typo", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "jsmtih", "Workstation": "WS-0233"},
  {"_expect": false, "_note": "deleted account, real convention", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc-backup", "Workstation": "APP-02"},
  {"_expect": false, "_note": "real admin, wrong password", "EventID": 4776, "Status": "0xc000006a", "TargetUserName": "administrator", "Workstation": "WS-0233"},
  {"_expect": false, "_note": "computer account of a retired SQL server", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "SQL01$", "Workstation": "APP-02"}
]
```
```yaml filter focus="8-14"
title: Contoso account naming convention
logsource:
  product: windows
  service: security
filter:
  rules:
    - ef94c902-2110-40a8-907b-f6a563c7b151 # Logon for a guessed account name
  convention:
    TargetUserName|startswith:
      - 'svc-'
      - 'adm-'
  computer:
    TargetUserName|endswith: '$'
  condition: not (convention or computer)
```

The filter holds your naming convention, which an attacker doesn't know until they query the directory. Keep it in the same repository as your account provisioning rules and change both together. If your convention is `svc_`, put `svc_` in the filter and accept that guessed `svc_sql` drops out with it.

> [!NOTE] Machine accounts
> The filter also drops names that end in `$`. The `guessed` prefixes match a computer account such as `SQL01$`. Splunk's version does the same with `TargetUserName!=*$`.

One guessed name is enough for `level: high`. A burst of them from one `Workstation` is the spray shape. The [value_count correlation](https://detection.studio/docs/deeper/spraying#counting-distinct-accounts) from the spraying page works unchanged on this rule as its base.

## Queries for missing tables

A `42P01` error against a credential-shaped name suggests someone working from a guessed schema. A deployed application rarely queries tables its own migrations didn't create. PostgreSQL raises this SQLSTATE (`undefined_table`) with the message `relation "..." does not exist`. With `log_destination = 'jsonlog'` (PostgreSQL 15 and later), each error is one JSON line with `error_severity`, `state_code`, `statement`, `user` and `remote_host`.

```sigma live focus="6-15"
title: Query for a non-existent credential table
logsource:
  product: postgresql
  service: postgresql
detection:
  selection:
    state_code: '42P01'
  credential_shaped:
    statement|contains:
      - 'credential'
      - 'secret'
      - 'password'
      - 'api_key'
      - 'token'
  condition: selection and credential_shaped
level: high
```
```json events
[
  {"_expect": true, "_note": "agent assumes a langflow-style table", "error_severity": "ERROR", "state_code": "42P01", "message": "relation \"credential\" does not exist", "statement": "SELECT * FROM credential", "user": "app", "remote_host": "198.51.100.23"},
  {"_expect": true, "_note": "guessed key table", "error_severity": "ERROR", "state_code": "42P01", "message": "relation \"api_keys\" does not exist", "statement": "SELECT name, value FROM api_keys", "user": "app", "remote_host": "198.51.100.23"},
  {"_expect": false, "_note": "app bug before a migration ran", "error_severity": "ERROR", "state_code": "42P01", "message": "relation \"invoice_lines\" does not exist", "statement": "SELECT * FROM invoice_lines WHERE id = $1", "user": "app", "remote_host": "192.0.2.15"},
  {"_expect": false, "_note": "missing column, real table", "error_severity": "ERROR", "state_code": "42703", "message": "column \"token\" does not exist", "statement": "SELECT token FROM sessions", "user": "app", "remote_host": "192.0.2.15"}
]
```

Real applications do hit `42P01` during a deployment, before migrations finish, so the rule also needs the credential-shaped names. Run a second, broader rule on any `42P01` from a `remote_host` outside your application subnet.

> [!WARNING] The app's own account
> Don't filter on `user`. It looks legitimate when an agent has taken over an application host. The agent connects with the application's own database role. The guess is in the statement.

## Other tells

Logons for a guessed name are the highest-value tell. The same idea applies wherever a mistaken assumption leaves an error. Rank the tells below by how much your logging already captures.

| Tell | Where it shows | Notes |
| --- | --- | --- |
| Logon for a guessed name | 4776 `Status` or 4625 `SubStatus` `0xC0000064` | Highest value. Needs failure auditing for Credential Validation or Logon. |
| Query for a missing table | PostgreSQL `42P01`, MySQL error 1146 | PostgreSQL writes it to the server log. MySQL needs an audit log that records error codes. |
| Tool that isn't installed | Ubuntu's `command_not_found_handle` runs `/usr/lib/command-not-found` with the missing name | Interactive shells only. Agents often run `bash -c`, which skips it, so treat this as a bonus. |

> [!FIELD] Sysdig, 2026
> An LLM-driven database dump assumed a langflow-style schema and a credential table that matches no langflow release. Sysdig's write-up follows the intrusion [from a CVE to an internal database in four pivots](https://sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots). Where a guess like that is wrong, the database answers with `42P01`, and the rule above fires on the first query.

Deploy the 4776 rule with the filter first. It's cheap to run and its false positives point at real account hygiene work. Add the database rule wherever a database is reachable from a host that runs internet-facing code.

## Hunting tips

Malware that asks a model for its next command produces different command lines on each run, so rules on the command text age fast. Google's Threat Intelligence Group describes PROMPTSTEAL, which APT28 used in Ukraine and CERT-UA reported as LAMEHUG, asking Qwen2.5-Coder through the Hugging Face API for commands, then running them "blindly" and staging output under `C:\Programdata\info`. Hunt on what the prompt fixes in place, such as the staging folder and the API host, and on the failures blind execution leaves when a generated command doesn't fit the host.

A file write rule on `%TEMP%\thinking_robot_log.txt` is a cheap way to catch PROMPTFLUX, which logs model responses there according to the same report. Later samples can change the name.

Guessed AWS account IDs show up in CloudTrail. In an intrusion that [Sysdig](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes) attributes to an LLM-assisted attacker, the `AssumeRole` calls included the accounts `123456789012` and `210987654321`, which were outside the victim's organization. Hunt for failed `AssumeRole` calls from your principals to account IDs you don't own.

## Testing the rules

Try to log on with a made-up name, and give the domain controller's IP address instead of its name. The address makes Windows use NTLM and write event 4776.

```powershell
net use \\192.0.2.10\IPC$ /user:CONTOSO\svc_sigma_test wrong-password
```

For the database rule, ask PostgreSQL for a table you don't have.

```bash
psql -h db01 -c 'SELECT * FROM user_credentials_sigma_test'
```

## Sigma rules on GitHub

Public rules for this tell are rare. The closest ones look for unknown account names in bulk, which is the spraying view of the same event.

| Rule | Repository | Covers |
| --- | --- | --- |
| [Brutforce enumeration with non existing users (login)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-brutforce%20enumeration%20with%20unexisting%20users.yaml) | mdecrevoisier/SIGMA-detection-rules | 4625 with `0xc0000064`, plus a correlation on 20 names in 30 minutes (experimental) |
| [Brutforce enumeration on Windows OpenSSH server with non existing user](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-openssh/win-os-OpenSSH%20brutforce%20enumeration%20with%20unexisting%20users.yaml) | mdecrevoisier/SIGMA-detection-rules | The same status from `sshd.exe` on Windows OpenSSH (experimental) |
| [SQL Server brutforce enumeration with non existing users](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-sql_server/sql_server-brutforce%20enumeration%20with%20unexisting%20users.yaml) | mdecrevoisier/SIGMA-detection-rules | SQL Server audit 33205 failures for logins that don't exist, the database version of a guessed name (experimental, legacy count syntax) |

## References

- [Anthropic: Disrupting the first reported AI-orchestrated cyber espionage campaign](https://www.anthropic.com/news/disrupting-AI-espionage)
- [Sysdig: AI agent at the wheel](https://sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots)
- [Splunk Security Content: Windows Multiple Invalid Users Failed To Authenticate Using NTLM](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_multiple_invalid_users_failed_to_authenticate_using_ntlm.yml)
- [PostgreSQL: errcodes.txt](https://github.com/postgres/postgres/blob/master/src/backend/utils/errcodes.txt)
- [PostgreSQL: jsonlog.c field names](https://github.com/postgres/postgres/blob/master/src/backend/utils/error/jsonlog.c)
- [Debian sources: bash_command_not_found](https://sources.debian.org/src/command-not-found/23.04.0-3/bash_command_not_found)
- [Google Threat Intelligence Group: Advances in threat actor usage of AI tools](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)
- [Sysdig: AI-assisted cloud intrusion achieves admin access in 8 minutes](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes)
