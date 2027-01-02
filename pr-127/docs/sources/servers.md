# Server and network logs

> The conditions that write Kubernetes audit events, web access lines, PostgreSQL errors, ESXi shell commands, Snowflake logins, vCenter events and Zeek DCE-RPC records.

Source: https://detection.studio/docs/sources/servers

Before you investigate a missing request in your SIEM, check whether the server or sensor had a chance to record it. The Kubernetes API server needs an audit policy and Zeek needs a copy of the traffic. PostgreSQL can log errors while leaving successful queries unrecorded.

For ESXi and vCenter, check the [syslog relay](https://detection.studio/docs/coverage/telemetry#syslog-and-appliances) too. Events can go missing there even after the server has logged them.

## Kubernetes audit log

| Property | Detail |
| --- | --- |
| Written when | A request to the API server reaches a stage that its first matching audit policy rule records |
| Not written when | The first matching rule has level `None`, the request falls through every rule, or the policy omits that stage |
| Written on | The API server that handled the request |
| Setting | `--audit-policy-file` for the policy, plus `--audit-log-path` or `--audit-webhook-config-file` for the output |
| Volume | High. Up to three events per exec, one per stage |

Read the policy from the top. The first rule that matches a request sets its level, so a broad `Metadata` rule above the `Request` rule for pods leaves `requestObject` empty.

One exec can produce three events with the same `auditID`. Look for `RequestReceived` and `ResponseStarted`, then `ResponseComplete` when the session closes.

A `pods/exec` rule that matches only `create` misses WebSocket clients, which open the exec with a `GET` that is logged as `get`. `verb` comes from the HTTP method, so a `POST` is `create`, and the check for `create` permission that Kubernetes 1.35 added to those upgrades leaves the audited verb as `get`. The [exec page](https://detection.studio/docs/deeper/kubernetes-exec) has a rule for both.

Rules that read it: [Kubernetes exec and privileged pods](https://detection.studio/docs/deeper/kubernetes-exec).

## Web server access log

| Property | Detail |
| --- | --- |
| Written when | The server finishes a request, after the last byte of the response is sent or the connection drops |
| Not written when | A proxy or CDN in front blocks the request or answers it from cache, or `access_log` is `off` for that location |
| Written on | The web server that answered, and separately on each proxy in front |
| Setting | `access_log` and `log_format` in nginx, `CustomLog` and `LogFormat` in Apache |
| Volume | High. One line per request |

The nginx `$time_local` is the time of the log write, while Apache's `%t` is the time the request was received. A long download is logged when it ends, so add `$request_time` or `%D` to recover the duration.

The `combined` format has no request body, so a rule on `cs-uri-query` misses an SSRF URL sent in a `POST`. Only the path is logged. That field comes from your parser. Behind a proxy, `$remote_addr` is the proxy's address until `real_ip_header` and `set_real_ip_from` name the header and the proxies you trust.

Rules that read it: [Instance metadata credentials](https://detection.studio/docs/deeper/metadata-credentials).

## PostgreSQL server log

| Property | Detail |
| --- | --- |
| Written when | A statement raises an error, or a message reaches the `log_min_messages` level |
| Not written when | The statement succeeds, because `log_statement` defaults to `none` |
| Written on | The database server, to `stderr` by default |
| Setting | `log_min_error_statement` at its default of `error`, and `log_destination = 'jsonlog'` with `logging_collector` on |
| Volume | Low with the defaults, high with `log_statement = 'all'` |

A failed query is logged with its SQL text. `log_min_error_statement` defaults to `error`. The attacker's next query, against a table that exists, leaves no line. Setting `log_statement` to `ddl` or `mod` adds schema changes or writes, but only `all` adds a plain `SELECT`, and logged statements can contain passwords.

`log_connections` is off by default too, though failed logins are still logged. The `state_code`, `statement` and `remote_host` keys belong to `jsonlog`. The default `stderr` prefix omits the client address.

Rules that read it: [Hallucination tells](https://detection.studio/docs/deeper/hallucinations).

## Snowflake login history

| Property | Detail |
| --- | --- |
| Written when | A user, integration or service account tries to authenticate to the Snowflake account, whether or not it succeeds |
| Written on | The `LOGIN_HISTORY` view in `SNOWFLAKE.ACCOUNT_USAGE`, which keeps a year |
| Setting | On by default. The reader needs the `SNOWFLAKE.SECURITY_VIEWER` role, and each poll uses warehouse credits |
| Volume | Low. One row per login, up to 2 hours late |

`SECOND_AUTHENTICATION_FACTOR` is null for any login without MFA, tokens and key pairs included, so a rule on that column alone matches your integrations too, and `USER_NAME` is null when Snowflake can't match a failed attempt to a user.

Rules that read it: [Stolen Snowflake credentials](https://detection.studio/docs/deeper/snowflake-logins).

## ESXi shell log

| Property | Detail |
| --- | --- |
| Written when | A user types a command in the ESXi Shell, including over an SSH session |
| Not written when | The change comes through vCenter or the host API, which `hostd.log` records |
| Written on | The ESXi host, in `/var/log/shell.log` |
| Setting | On by default. Set `Syslog.global.logHost` to forward it, as it is undefined on a new host |
| Volume | Low. One line per command |

A match on `vim-cmd vmsvc/power.off` in the shell log shows an attempt. The line has no exit status. It holds the shell's process ID, the user and the command, as in `shell[264180]: [root]: esxcli vm process list`. Source addresses are in `auth.log`.

Test how your build logs a command passed as an argument, such as `ssh root@esxi01.contoso.com 'vim-cmd vmsvc/getallvms'`, because it isn't typed at a shell prompt. ESXi audit records add the login's source address and the exit status. They are off until you set `Syslog.global.auditRecord.storageEnable` and `Syslog.global.auditRecord.remoteEnable` to true. Without a persistent scratch location, `/var/log` is lost at reboot.

Rules that read it: [ESXi ransomware](https://detection.studio/docs/advanced/esxi-ransomware).

## vCenter events

| Property | Detail |
| --- | --- |
| Written when | Someone logs in to vCenter, or an administrative or automated change is made to a host, VM or cluster |
| Written on | vCenter Server, in its internal PostgreSQL database |
| Setting | `vpxd.event.syslog.enabled`, true by default, and a syslog server in the appliance management interface, unset by default |

vCenter sends events to syslog only once a forwarding target exists, and stores each one in its own database. Check the Syslog page on port 5480 and confirm the target shows as reachable.

Match on the event type. The message is display text filled in from a template. Google's UNC3944 guidance names `HostServiceStartedEvent`, a community list of vSphere 8 events has `esx.audit.ssh.enabled` instead, and the [ESXi ransomware](https://detection.studio/docs/advanced/esxi-ransomware#ssh-started-from-vcenter) rule matches both. Turn SSH on for a lab host to see which one yours sends.

Rules that read it: [ESXi ransomware](https://detection.studio/docs/advanced/esxi-ransomware).

## Zeek DCE-RPC log

| Property | Detail |
| --- | --- |
| Written when | Zeek sees the response to an RPC call whose interface it saw the client bind to, over TCP or an SMB pipe |
| Not written when | SMB3 encryption covers the pipe, the call ends in an RPC fault, or `ignored_operations` lists the operation |
| Written on | The Zeek sensor, in `dce_rpc.log` |
| Setting | The analyzer loads by default. Traffic between the two hosts has to reach the sensor through a tap or mirror port |

An interface missing from Zeek's built-in table is logged as `unknown-` and the UUID. Zeek takes `endpoint` from the interface UUID in the bind and `operation` from the operation number in the request, then looks both up in that table. The default ignore list drops noisy `winreg`, `spoolss` and `wkssvc` operations, including remote registry opens and queries.

SMB3 encryption hides the call from Zeek. It parses only the outer transform header, so a service created over `svcctl` or `ntsvcs` leaves no line here. An SMB client can request that encryption itself, and `Set-SmbServerConfiguration -EncryptData $true` turns it on for a whole server. Pair the rule with the pipe's 5145 event on the target, as [NTSVCS lateral movement](https://detection.studio/docs/advanced/ntsvcs-lateral-movement) does.

Rules that read it: [Service creation over ntsvcs](https://detection.studio/docs/advanced/ntsvcs-lateral-movement).

## References

- [Kubernetes: Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes: AuthorizePodWebsocketUpgradeCreatePermission feature gate](https://github.com/kubernetes/website/blob/main/content/en/docs/reference/command-line-tools-reference/feature-gates/AuthorizePodWebsocketUpgradeCreatePermission.md)
- [nginx: ngx_http_log_module](https://nginx.org/en/docs/http/ngx_http_log_module.html)
- [Apache: mod_log_config](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html)
- [PostgreSQL: Error reporting and logging](https://www.postgresql.org/docs/current/runtime-config-logging.html)
- [Snowflake: LOGIN_HISTORY view](https://docs.snowflake.com/en/sql-reference/account-usage/login_history)
- [Google Threat Intelligence Group: Defending vSphere from UNC3944](https://cloud.google.com/blog/topics/threat-intelligence/defending-vsphere-from-unc3944)
- [VMware: vSphere 8 security configuration guide](https://github.com/vmware/vcf-security-and-compliance-guidelines/tree/main/security-configuration-hardening-guide/vsphere/8.0)
- [Zeek: DCE-RPC script source](https://github.com/zeek/zeek/blob/master/scripts/base/protocols/dce-rpc/main.zeek)
