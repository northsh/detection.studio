---
icon: cloud
title: Roll your own
description: Own every stage from collection to alert on a data lake, Loki, SQLite or CSV exports, and test the whole path on every run.
---

This page is for teams that collect and store logs themselves, in a data lake, in Loki, in SQLite on a laptop or as CSV exports from another tool. Nothing arrives parsed, timestamped or alerted by default. Each stage is a place where a rule can fail without an error, so your test has to cross all of them.

> [!TIP] Do this
> 1. Write down every stage between the host and the alert channel, starting with the [log sources each technique needs](/docs/principles/collection), and the check for each stage.
> 2. Send a marker event in at the collection end on every run, and alert when no canary alert comes out.
> 3. Store event time and ingest time in separate columns from day one.

## Stages you own

| Stage | What breaks | Check |
| --- | --- | --- |
| Collection | An agent or forwarder stops, credentials for a cloud export expire | Hosts and sources reporting per hour, as [log sources](/docs/sources) and [silent hosts](/docs/deeper/silent-hosts#hosts-that-stopped-sending) show |
| Parsing | A log format changes after an upgrade, a field ends up in the wrong column | Share of rows with each rule field populated, as [checking fields](/docs/principles/fields) shows |
| Timestamps | Local time without a zone, ingest time stored as event time | Event time minus ingest time per source, as [late events](/docs/late-events) shows |
| Rules | A rule expects a field your table doesn't have | Rule tests in [CI](/docs/ci) against rows from your own tables |
| Alerting | A scheduler job fails, a webhook token expires | A canary alert every run, and an alert when it's missing |

## Testing the whole path

Write a marker at the source on a schedule, let your normal pipeline carry it, and check that a canary rule fires and the alert reaches the channel. On a Linux host, `logger` writes a syslog line you can match on.

```bash
logger -t ds-canary "ds-canary $(date -u +%Y%m%dT%H%MZ)"
```

When the canary alert is missing, search for the marker stage by stage, from raw storage to the parsed table, the rule output and the alert channel. The first stage without it is the one that broke. Run the same check for every source family you collect, as one healthy syslog feed says nothing about the CloudTrail export.

[Testing with real data](/docs/principles/testing) covers the per-rule tests, and [source health](/docs/principles/source-health) covers volume and lag baselines. Give each stage a named [owner](/docs/principles/ownership), who gets the canary alert when that stage stops.

## Guides per store

| Store | Guide |
| --- | --- |
| Athena, Databricks, ClickHouse | [SQL data lakes](/docs/datalake) |
| Grafana Loki | [Labels, streams and the ruler](/docs/loki) |
| SQLite | [Offline hunting on exported logs](/docs/sqlite) |

## References

- [SigmaHQ: pySigma](https://github.com/SigmaHQ/pySigma)
- [man7.org: logger(1)](https://man7.org/linux/man-pages/man1/logger.1.html)
