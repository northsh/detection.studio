# Stolen Snowflake credentials

> Catch a stolen password, token or private key signing in to Snowflake, by checking each service account's login against the network it belongs to.

Source: https://detection.studio/docs/deeper/snowflake-logins

> [!TIP] Page summary
> - Alert on successful logins with a credential that works without a prompt: a password without a second factor, an OAuth token, a programmatic access token or a key pair.
> - Tie each service account to its own source range in a filter file. One shared allowlist lets any stolen token work from any vendor's network.
> - Put the same ranges in a Snowflake network policy. The login view arrives up to two hours late, which is long enough to copy a table.

Snowflake accounts are robbed with valid credentials, so the login record is your first evidence. In 2024 UNC5537 signed in to customer accounts with passwords taken by infostealers, some of them unchanged for four years. [Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion) and Snowflake notified about 165 organisations. In April 2026 the stolen credential was a token: attackers used ones reportedly taken from the analytics vendor Anodot to enter [its customers' Snowflake accounts](https://www.techradar.com/pro/security/snowflake-customers-suffer-data-theft-attacks-after-third-party-issue-company-confirms-unusual-activity).

Snowflake is ending password-only logins. Its [rollout plan](https://docs.snowflake.com/en/user-guide/security-mfa-rollout) set the last phase for August to October 2026, account by account, with extensions possible. Tokens and keys are what remains to steal.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Snowflake login history](https://detection.studio/docs/sources/servers#snowflake-login-history) | A user, integration or service account tries to authenticate to the Snowflake account, whether or not it succeeds | A connector that polls `ACCOUNT_USAGE.LOGIN_HISTORY`, with the `SNOWFLAKE.SECURITY_VIEWER` role |

Snowflake keeps logins in its own view, `SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY`. Search them there or in your SIEM.

| Where | How a rule runs there | Delay |
| --- | --- | --- |
| Your SIEM | A connector polls the view with SQL, then the converted rules below run as usual. [Elastic](https://www.elastic.co/docs/reference/integrations/snowflake) (in preview) and [Sentinel](https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/Snowflake) have one | The view's, up to 2 hours, plus the polling interval |
| Snowflake | A scheduled SQL query that you write by hand, as pySigma has no Snowflake backend | Up to 2 hours |

Set the rule's look-back past that delay, or the search misses late rows. The rules below use Snowflake's own column names, which a [pipeline](https://detection.studio/docs/data-quality/field-mapping) maps to your connector's. In Elastic, the first factor is `snowflake.login_history.first_authentication_factor`.

## Common rule failures

Matching a password without a second factor covers the 2024 intrusions, so it is the obvious rule to start with.

```sigma live exercise focus="6-10"
title: Snowflake login without MFA
logsource:
  product: snowflake
  service: login_history
detection:
  selection:
    EVENT_TYPE: LOGIN
    IS_SUCCESS: 'YES'
    FIRST_AUTHENTICATION_FACTOR: PASSWORD
    SECOND_AUTHENTICATION_FACTOR: null
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A password from an infostealer log signs in as an analyst with no MFA", "EVENT_ID": "393754014361001", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A token stolen from a cost-monitoring vendor is used from the thief's server", "EVENT_ID": "393754014361002", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "203.0.113.77", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A copied private key signs in as the load job", "EVENT_ID": "393754014361003", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_LOADER", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "GO_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "RSA_KEYPAIR", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "The vendor's own servers use the same token", "EVENT_ID": "393754014361004", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "198.51.100.20", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "An engineer passes Duo", "EVENT_ID": "393754014361005", "EVENT_TYPE": "LOGIN", "USER_NAME": "BOB.LARSEN", "CLIENT_IP": "192.0.2.10", "REPORTED_CLIENT_TYPE": "SNOWFLAKE_UI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": "MFA_TOKEN", "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "A stolen password is refused", "EVENT_ID": "393754014361006", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "NO", "ERROR_MESSAGE": "INCORRECT_USERNAME_PASSWORD"}
]
```

The stolen vendor token and the copied private key both get in unseen. Once your account reaches the last rollout phase, this rule stops matching anything, and a quiet rule looks like good news. Before reading on, try to cover the other credentials. Then look at what the vendor's own login does to your rule.

## How to fix it

> [!SUCCESS]- Show the answer
> List the factors that need nothing typed or tapped: `OAUTH_ACCESS_TOKEN`, `PROGRAMMATIC_ACCESS_TOKEN` and `RSA_KEYPAIR`, next to the password without a second factor. Every integration now matches on every login, so the rule needs a filter that knows where each one lives. A stolen token is identical to the original. The address it arrives from is the difference you can log.

```sigma live focus="7-19" open="filter"
title: Snowflake login with a replayable credential
id: 3f8d2b67-9a14-4c5e-b7d3-60e1c8a94f52
logsource:
  product: snowflake
  service: login_history
detection:
  selection:
    EVENT_TYPE: LOGIN
    IS_SUCCESS: 'YES'
  password_only:
    FIRST_AUTHENTICATION_FACTOR: PASSWORD
    SECOND_AUTHENTICATION_FACTOR: null
  token_or_key:
    FIRST_AUTHENTICATION_FACTOR:
      - OAUTH_ACCESS_TOKEN
      - PROGRAMMATIC_ACCESS_TOKEN
      - RSA_KEYPAIR
  condition: selection and (password_only or token_or_key)
level: high
```
```yaml filter [filters/snowflake-service-accounts.yml] focus="8-14"
title: Contoso Snowflake service accounts at home
logsource:
  product: snowflake
  service: login_history
filter:
  rules:
    - 3f8d2b67-9a14-4c5e-b7d3-60e1c8a94f52 # Snowflake login with a replayable credential
  costmon:
    USER_NAME: SVC_COSTMON
    CLIENT_IP|cidr: 198.51.100.0/26 # The vendor's published egress range
  loader:
    USER_NAME: SVC_LOADER
    CLIENT_IP|cidr: 192.0.2.64/28 # Our own NAT gateways
  condition: not (costmon or loader)
```
```json events
[
  {"_expect": true, "_note": "A password from an infostealer log signs in as an analyst with no MFA", "EVENT_ID": "393754014361001", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A token stolen from a cost-monitoring vendor is used from the thief's server", "EVENT_ID": "393754014361002", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "203.0.113.77", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A copied private key signs in as the load job", "EVENT_ID": "393754014361003", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_LOADER", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "GO_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "RSA_KEYPAIR", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "The vendor's own servers use the same token", "EVENT_ID": "393754014361004", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "198.51.100.20", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "An engineer passes Duo", "EVENT_ID": "393754014361005", "EVENT_TYPE": "LOGIN", "USER_NAME": "BOB.LARSEN", "CLIENT_IP": "192.0.2.10", "REPORTED_CLIENT_TYPE": "SNOWFLAKE_UI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": "MFA_TOKEN", "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "A stolen password is refused", "EVENT_ID": "393754014361006", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "NO", "ERROR_MESSAGE": "INCORRECT_USERNAME_PASSWORD"}
]
```

Each filter entry pairs a user with a range. A flat list of trusted addresses would let `SVC_LOADER`'s key pass from the monitoring vendor's network, and vendor ranges on a public cloud are shared with whoever rents a server there.

People can hold OAuth tokens too. A BI tool that signs in on behalf of its users produces `OAUTH_ACCESS_TOKEN` under each person's name, so give the tool an entry with its range and client type, and no user. Don't filter on `REPORTED_CLIENT_TYPE` alone: the client sends that value itself, and [Snowflake says](https://docs.snowflake.com/en/sql-reference/account-usage/login_history) it isn't authenticated.

## Triage

Read what the session did before you ask who it was. `QUERY_HISTORY` carries the login's `EVENT_ID` in `AUTHN_EVENT_ID` and arrives sooner, within 45 minutes.

```sql
SELECT start_time, query_type, query_text,
       rows_written_to_result, outbound_data_transfer_bytes
FROM snowflake.account_usage.query_history
WHERE authn_event_id = 393754014361002
ORDER BY start_time;
```

`SHOW TABLES`, then `CREATE TEMP STAGE`, `COPY INTO` that stage and `GET` is the order UNC5537 worked in. If you see it, disable the user first. A vendor that moved to new addresses is the usual false positive, and its queries look like last week's.

## Blind spots

A thief who works from inside the vendor's network passes the filter, as the address is right. For your few accounts that read customer tables, baseline the volume in `QUERY_HISTORY` as well.

Single sign-on logins don't match either. Snowflake sees the identity provider's assertion, so a hijacked Okta or Entra session belongs to the rules on [Okta](https://detection.studio/docs/sources/okta) and [Entra ID](https://detection.studio/docs/sources/entra-id) logs.

## Network policies

A network policy refuses the login that this rule can only report. Check that yours covers a stolen token, as the credential type changes which policy applies.

| Credential or policy | Behaviour |
| --- | --- |
| Snowflake OAuth token | The user's own policy is ignored for token requests. Put the vendor's range on the security integration or the account |
| Programmatic access token | Needs a network policy by default. An authentication policy with `NETWORK_POLICY_EVALUATION` at `ENFORCED_NOT_REQUIRED` or `NOT_ENFORCED` removes that protection |
| Policy on a user | Replaces the account's policy, so a wide one here undoes a strict one there |

## Hunting tips

Refused logins from anonymous VPNs show you which credentials to rotate. Snowflake's [Malicious IP Protection](https://docs.snowflake.com/en/user-guide/malicious-ip-protection) blocks VPN, proxy and Tor addresses by default. UNC5537 came mainly through the Mullvad and Private Internet Access VPNs. A blocked attempt has `IS_SUCCESS` `NO` and a `malicious_ip_protection_info` entry in `LOGIN_DETAILS`. A service account in that list has no reason to be on a VPN.

A token used from two networks on the same day may have been copied, even when both ranges are in your filter. `FIRST_AUTHENTICATION_FACTOR_ID` identifies the credential, so count distinct `CLIENT_IP` values per ID.

## Testing the rule

Give a test service user a programmatic access token and a network policy that allows your lab's address, then leave the user out of the filter file. Sign in once with the token through SnowSQL or the Python connector, and the alert should arrive within two hours plus your polling interval. Add the user and its range to the filter, sign in again, and it should stay quiet.

## References

- [Mandiant: UNC5537 targets Snowflake customer instances](https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion)
- [Snowflake: LOGIN_HISTORY view](https://docs.snowflake.com/en/sql-reference/account-usage/login_history)
- [Snowflake: QUERY_HISTORY view](https://docs.snowflake.com/en/sql-reference/account-usage/query_history)
- [Snowflake: Network policies](https://docs.snowflake.com/en/user-guide/network-policies)
- [Snowflake: Programmatic access tokens](https://docs.snowflake.com/en/user-guide/programmatic-access-tokens)
- [Snowflake: Malicious IP Protection](https://docs.snowflake.com/en/user-guide/malicious-ip-protection)
- [Snowflake: Planning for the deprecation of single-factor passwords](https://docs.snowflake.com/en/user-guide/security-mfa-rollout)
- [Datadog: Threat hunting and monitoring in Snowflake](https://securitylabs.datadoghq.com/articles/a-guide-to-threat-hunting-and-monitoring-in-snowflake/)
- [Panther: Snowflake login without MFA](https://github.com/panther-labs/panther-analysis/blob/develop/rules/snowflake_rules/snowflake_stream_login_without_mfa.yml)
- [TechRadar: Anodot breach hits Snowflake customers](https://www.techradar.com/pro/security/snowflake-customers-suffer-data-theft-attacks-after-third-party-issue-company-confirms-unusual-activity)
