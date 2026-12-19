---
icon: filter
title: Tune with a paper trail
description: Give every exclusion a reason, an owner and a review date, and list the ones past due each month.
---

Every exclusion needs a written reason, a named owner and a date when someone looks at it again. A filter added at 2 a.m. to stop a noisy rule stays in force long after the tool it allowed is gone, and an attacker who matches it raises no alert. The three fields turn each exclusion into a decision someone can defend or delete.

> [!TIP] Do this
> 1. Keep exclusions in [filter files](/docs/pipelines/filters), one file per tool or team, outside the rule.
> 2. Add `reason`, `owner` and `review` keys to each filter file, with a change ticket in the reason.
> 3. List filters past their review date every month, and send each to its owner.
> 4. Require a second reviewer on every change to `filters/`.

## Fields in the filter file

pySigma reads a filter's `title`, `logsource` and `filter` keys and ignores other top-level keys, so the three fields can go at the top of the file. sigma-cli 4.2.0 converts with them in place, and `sigma check` raises no issue. The example is the RC4 exclusion from [Kerberoasting](/docs/deeper/kerberoasting#filter-on-the-service), where every filter entry is an account someone still has to fix.

```sigma live targets="splunk,esql@ecs_windows"
title: Kerberoasting with RC4 tickets
id: f82e82a4-3f99-4218-918c-fb310f88a757
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TicketEncryptionType: '0x17'
  filter_main_machine:
    ServiceName|endswith: '$'
  filter_main_krbtgt:
    ServiceName: krbtgt
  condition: selection and not 1 of filter_main_*
level: medium
```
```json events
[
  {"_expect": false, "_note": "The ERP middleware host requests its usual RC4 ticket", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "ERPAPP01$@CONTOSO.COM", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.0.2.60"},
  {"_expect": true, "_note": "An attacker roasts the same account from a workstation", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:198.51.100.40"}
]
```
```yaml filter focus="2-4"
title: ERP middleware still uses RC4
reason: The ERP middleware on ERPAPP01 cannot request AES tickets until the 2027 upgrade, CHG-5120
owner: alice@contoso.com
review: 2027-03-31
logsource:
  product: windows
  service: security
filter:
  rules:
    - f82e82a4-3f99-4218-918c-fb310f88a757 # Kerberoasting with RC4 tickets
  selection:
    ServiceName: svc_erplegacy
    IpAddress: '::ffff:192.0.2.60'
  condition: not selection
```

Write the reason so a new hire can check it, and point it at a ticket so the history outlives its author. The review date here is the upgrade, the day the account should move to AES and the filter should go.

`review` differs from the `expires` key on [Filter files](/docs/pipelines/filters#silence-a-rule-until-a-date). An expired filter is meant to disappear, as with a two-week pentest. A filter past its review date stays in force until the owner renews it or deletes it.

## Listing overdue filters

ISO dates sort as text, so `awk` can compare them without a date library.

```bash
grep -H '^review:' filters/*.yml | awk -v today="$(date +%F)" '$2 < today'
grep -L '^review:' filters/*.yml
```

The first line prints each filter past its review date. The second prints filters with no review date at all, which you should treat as overdue. On a sample `filters/` folder with one date in 2027 and one in November 2026, the first line printed only the November file.

```text
filters/scanner.yml:review: 2026-11-30
```

Run both lines on a monthly schedule and open a ticket per file for its owner. In the [CI workflow](/docs/ci), `test -z "$(grep -L '^review:' filters/*.yml)"` fails the pull request when any filter has no date.

## The review

The owner reads the filter with the rule's recent alerts beside it and picks one of three outcomes. Renew it with a new date, narrow it to fewer fields an attacker controls, or delete it and let the rule fire. Record the outcome in the ticket the reason points to. [Managing rule packs](/docs/packs/managing#ownership-and-review) covers the `CODEOWNERS` setup that forces a second reviewer on `filters/`.

A managed platform keeps many exclusions in its console, outside Git, so export them each quarter and track the same three fields in a ticket per exclusion. A self-built pipeline keeps them all in `filters/`, where the commands above cover every one.

## References

- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
