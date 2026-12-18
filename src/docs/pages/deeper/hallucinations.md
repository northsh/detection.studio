---
icon: target
title: Hallucination tells
description: Catch attackers who act on guesses, from logons for accounts that never existed to queries for tables that were never created.
badges: ["0xC0000064", "42P01", "filters", "ai attackers"]
---

> [!TIP] Do this
> Alert on failures that someone with real knowledge of your environment would not produce. Start with event 4776 and status `0xC0000064` for account names that look guessed (`administrator2`, `svc_sql`, `root`), and put your own naming convention in a filter file so stale configurations drop out. Add PostgreSQL `42P01` errors for tables with credential-shaped names.

LLM agents act on assumptions. Anthropic's November 2025 report on an AI-orchestrated espionage campaign says Claude "occasionally hallucinated credentials". In a case Sysdig published in 2026, an agent dumped a database on the assumption that it followed a langflow-style schema and held a credential table, which no langflow release has. A human operator with a foothold checks first; an agent often guesses, and each wrong guess leaves an error in a log.

This page is the site's own synthesis from those two reports. Neither report publishes these detections, and we know of no vendor rule that frames them this way. The traces are high on the [Pyramid of Pain](/docs/method/robustness): an attacker can rotate infrastructure and tools in minutes, while learning your environment takes time and leaves its own traces.

## Accounts that never existed

On a domain controller, event 4776 records NTLM credential validation, and `Status` `0xC0000064` means the user name does not exist. Splunk's [ESCU rule](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_multiple_invalid_users_failed_to_authenticate_using_ntlm.yml) uses the same code and calls it "non-existent usernames". The [password spraying](/docs/deeper/spraying) page counts these per source. This page asks a different question: does the name itself look like a guess?

The rule below alerts on every logon for a missing account.

```sigma live targets="splunk,esql,esql@ecs_windows" focus="6-9"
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

The rule matches all five, and two of them are noise. Typos happen on every login screen, and decommissioned service accounts linger in scheduled tasks and connection strings for years. In a domain of any size this rule fires hourly.

Before reading on, try to change the rule so it only fires for names an outsider would guess. Your environment's real naming convention is the key: here, service accounts are `svc-<app>` and admin accounts are `adm-<user>`.

## Guessed names, minus your convention

The fix has two parts. The rule lists the shapes that guessers reach for: default administrator names with digits appended, underscore service accounts, database logins, and `root`. A [filter file](/docs/pipelines/filters) then removes names that follow your own convention, because a missing `svc-backup` is a stale configuration that belongs in the account hygiene queue.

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
  {"_expect": false, "_note": "real admin, wrong password", "EventID": 4776, "Status": "0xc000006a", "TargetUserName": "administrator", "Workstation": "WS-0233"}
]
```
```yaml filter focus="8-12"
title: Our account naming convention
logsource:
  product: windows
  service: security
filter:
  rules:
    - ef94c902-2110-40a8-907b-f6a563c7b151 # Logon for a guessed account name
  selection:
    TargetUserName|startswith:
      - 'svc-'
      - 'adm-'
  condition: not selection
```

The filter holds the one fact about your domain that the attacker lacks, so keep it in the same repository as your account provisioning rules and change both together. If your convention is `svc_`, swap the guessed prefix for `svc-`: the point is that the two lists never overlap.

> [!NOTE] Machine accounts
> Splunk's version adds `TargetUserName!=*$` to drop computer accounts. A guessed name never ends in `$`, so the `guessed` selection already excludes them here.

One guessed name is enough for `level: high`. A burst of them from one `Workstation` is the spray shape, and the [value_count correlation](/docs/deeper/spraying#counting-distinct-accounts) from the spraying page works unchanged on this rule as its base.

## Tables that were never created

PostgreSQL raises SQLSTATE `42P01` (`undefined_table`) with the message `relation "..." does not exist`. With `log_destination = 'jsonlog'`, each error is one JSON line with `error_severity`, `state_code`, `statement`, `user` and `remote_host`. A deployed application does not query tables its own migrations never created, so a `42P01` against a credential-shaped name is someone working from a guessed schema.

```sigma live targets="splunk,esql" focus="6-15"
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

Real applications do hit `42P01` during a deployment, before migrations finish, and that is why the rule needs the credential-shaped names. A second, broader rule on any `42P01` from a `remote_host` outside your application subnet is worth running too: an analyst with a real schema diagram does not produce it.

> [!WARNING] The app's own account
> An agent that has taken over an application host connects with the application's own database role, so `user` looks legitimate. Do not filter on `user`. The guess is in the statement.

## Other tells

The same idea applies wherever a mistaken assumption leaves an error. Rank them by how much your logging already captures.

| Tell | Where it shows | Notes |
| --- | --- | --- |
| Logon for a guessed name | 4776 or 4625 with `0xC0000064` | Highest value. Every domain controller logs it. |
| Query for a missing table | PostgreSQL `42P01`, MySQL error 1146 | Needs error logging shipped to the SIEM. |
| Tool that was never installed | Ubuntu's `command_not_found_handle` runs `/usr/lib/command-not-found` with the missing name | Interactive shells only. Agents often run `bash -c`, which skips it, so treat this as a bonus. |

> [!FIELD] Sysdig, 2026
> Sysdig's write-up of an LLM-driven intrusion that went [from a CVE to an internal database in four pivots](https://sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots) describes a dump that assumed a langflow-style schema and a credential table that matches no langflow release. Where a guess like that is wrong, the database answers with `42P01`, and the rule above fires on the first query.

My view: deploy the 4776 rule with the filter first, because it costs nothing and its false positives point at real account hygiene work. Add the database rule wherever a database is reachable from a host that runs internet-facing code.

## References

- [Anthropic: Disrupting the first reported AI-orchestrated cyber espionage campaign](https://www.anthropic.com/news/disrupting-AI-espionage)
- [Sysdig: AI agent at the wheel](https://sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots)
- [Splunk Security Content: Windows Multiple Invalid Users Failed To Authenticate Using NTLM](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_multiple_invalid_users_failed_to_authenticate_using_ntlm.yml)
- [PostgreSQL: errcodes.txt](https://github.com/postgres/postgres/blob/master/src/backend/utils/errcodes.txt)
- [PostgreSQL: jsonlog.c field names](https://github.com/postgres/postgres/blob/master/src/backend/utils/error/jsonlog.c)
- [Debian sources: bash_command_not_found](https://sources.debian.org/src/command-not-found/23.04.0-3/bash_command_not_found)
