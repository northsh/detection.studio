# Detection Studio docs rewrite: pitch and handoff


## The pitch

**Your AI is only as good as the alerts it’s given. When did you last check they still fire?**

Detection Studio’s docs become a vendor-neutral reference for proving detections work: about 100 techniques, each with prevention, a Sigma rule, test data and a way to show it still fires next week. The rewrite keeps the existing technique depth and rebuilds the foundations around one idea: efficacy.

### The problem nobody is measuring

- Teams now hand triage to AI models and agents. That works well for reading alerts.
- AI only sees what detections fire on. It cannot notice an alert that never came.
- Rules fail silently. A log source changes, a field is renamed, ingestion lags past the lookback window, an exclusion grows too wide. No error, no alert, nothing to triage.
- Everyone is testing the AI. Almost nobody is testing the detections underneath it.

### The thesis

Let AI do the triage. Humans own the efficacy. The guide is not anti-AI; it makes AI output worth trusting by proving what it can see.

### What a reader walks away with

- A short list of techniques they can **prove** they catch, and the ones they only hope they do.
- That gap list, rerun on a schedule, is what goes to leadership.
- The method works the same on a managed platform (CrowdStrike, Google SecOps, Sentinel) or a self-built lake fed from CSV exports.

### One-line versions

- For the talk: *“We don’t say we use AI. We can prove what it’s seeing.”*
- For the docs intro: *“AI can triage your alerts, but it can’t tell you which detections have quietly stopped working. This guide is about the engineering underneath.”*

## Who it’s for

The guide is organised by where a team is, not which vendor it bought. Target readers run security for organisations of roughly 1,000+ people, plus smaller teams (around 100 people) with someone passionate enough to build their own ingestion and telemetry pipeline.

| Team setup | What the platform handles | What is still their problem | How they test efficacy |
| --- | --- | --- | --- |
| Fully managed (CrowdStrike, Google SecOps, SentinelOne, Defender) | Collection, parsing, many vendor detections | Coverage gaps, custom rules, knowing what the vendor actually catches | From the outside: replay attack samples, time how long a known event takes to appear |
| Hybrid (Sentinel, Splunk, Elastic with some managed sources) | Search, storage, some content packs | Field mapping, ingestion lag, exclusions, rule drift | Scheduled test runs per rule plus source health checks |
| Roll your own (data lake, Loki, SQLite, exported CSVs) | Nothing by default | The whole pipe: collection, parsing, timestamps, rules, alerting | End to end: collection to rule to alert, every run |

### Tone rules

- Vendor-neutral. No lines like “people are leaving Splunk because…”; they date fast and put readers offside.
- Every platform is a tab under the Sigma rule, treated equally. Splunk and Elastic are two of many.
- Managed platform pages stay short: what the platform does for you, and what remains yours. Deep expertise in each vendor is not required.
- Written for humans first, structured so AI agents can consume it too (consistent templates, machine-readable test data).

## First principles: the three circles

A technique is only covered where three things overlap: attackers actually do it, you actually collect the log that records it, and a rule actually matches it.

*Diagram: Real coverage is only where all three circles overlap (coverage model · 3 circles)*

Nothing fails loudly when the middle shrinks. A renamed field, a lagging source or an over-wide exclusion quietly removes coverage, and an AI triaging alerts never sees the gap. This model works for human and AI readers alike because it is about the data, not who reads it. It becomes the first page of the First principles section.

## The ten principles

Each principle grows one circle of the coverage model or protects the overlap from shrinking. Together they become the Methodology section.

1. **Know what attackers really do.** Build from incident write-ups and threat reports, not just the ATT&CK list. Grows the first circle honestly.
2. **Collect on purpose.** Map each technique to the log source it needs and confirm you actually receive it. The second circle is usually smaller than people think.
3. **Check the fields are what you think.** The same event has different field names per platform and agent version. A wrong field name matches nothing, silently.
4. **Write against behaviour, not strings.** Match what the attacker has to do, so a renamed tool or obfuscated command doesn’t slip past.
5. **Test every rule with real data.** A true positive that must fire, and known noise that must not. If you can’t make it fire, it isn’t coverage.
6. **Watch your sources, not just your alerts.** Baseline volume per hour and typical delay for every source. A drop in volume, a jump in lag or an empty key field is an alert in its own right.
7. **Measure it.** Track the techniques you can prove you catch. Rerun weekly and report the trend.
8. **Tune with a paper trail.** Every exclusion has a reason, an owner and a review date, so a quick false-positive fix doesn’t blind you for good.
9. **Prefer prevention where you can.** If you can block it outright, the detection becomes the backup net, not the only one.
10. **Keep it portable; let AI triage, humans own efficacy.** Write logic once in Sigma and treat the platform as a detail. AI can write tests and summarise results, but a named person decides what counts as covered and signs off.

### Principle 6 in practice: ingestion lag

- A rule that looks back 15 minutes on a source that arrives 20 minutes late never fires.
- Write rules against event time, not arrival time, and size the lookback to cover worst-case lag.
- Check key fields are still populated after every agent or parser update.
- On managed platforms you can’t see the pipe, so test from outside: trigger a harmless known event and time how long it takes to appear. That one number says more about real coverage than any vendor dashboard.

### Principle 10 in practice: owning the silence

- Weekly run of every rule’s test data, with a red flag when a rule stops firing.
- One named owner per detection.
- Managed teams test the vendor’s promise; self-built teams test the whole pipe. Both produce the same output: proven, hoped-for, and missing.

## New information architecture

The data is the starting point, not the platform. The current \~60 technique pages carry over; the foundations around them are rebuilt.

| Section | Contents | Status vs today |
| --- | --- | --- |
| Prologue | The hook, the thesis, the three-circle model, the converter demo | Rewrite |
| Start with your data | Upload a CSV or JSON export from any SIEM or lake; check fields and timestamps; run your first rule test | New (front door) |
| First principles | The three circles; the ten principles, one page each | New, absorbs Pyramid of Pain and coverage pages |
| Efficacy testing | Test data format, scheduled reruns, source health baselines, the proven/hoped/missing report | New, absorbs Testing in CI and Late events |
| Where your team is | Managed, hybrid, roll-your-own: what’s yours to own in each | New, replaces vendor-first framing |
| Operating model 2027 | Where AI triage fits, who owns efficacy, exclusion governance, leadership reporting | Rewrite of “Detection engineering in 2027”, renamed so it doesn’t date |
| Log sources | Add endpoint: Sysmon, Windows Security, auditd; keep identity and cloud | Expand |
| Technique library | \~100 techniques on one template, grouped by ATT&CK tactic | Expand from \~60, re-template all |
| Platform tabs | One short page per platform: Splunk, Elastic, Sentinel, Defender, CrowdStrike, SecOps, SentinelOne, Loki, SQL lakes, SQLite | Equalise; add missing pages to the home page |
| Language quirks | Keep; promote to its own page | Keep |
| Changelog | Keep | Keep |

### Housekeeping fixes from the current site

- Home page cards and sidebar must list the same pages (Late events, CrowdStrike, SecOps, SentinelOne and SQL lakes are missing from the home page today).
- Every page shows a reading time.
- “Red team research” gets a proper title and group.
- Technique summaries all start with a verb (“Catch…”).
- Validate every ATT&CK ID against the current release in CI (EDR silencing is tagged T1685; confirm it).

## Technique page template

Every one of the \~100 technique pages uses the same sections in the same order, so the library reads as one reference and agents can parse it.

1. **What attackers are doing.** Two or three sentences grounded in real incidents, with sources. ATT&CK IDs as tags.
2. **Prevent it.** The configuration or control that blocks it outright, where one exists.
3. **Logs you need.** The log source and event IDs, and how to confirm you’re receiving them.
4. **Detect it.** The Sigma rule, first. Native queries for every platform in equal tabs beneath it.
5. **Test data.** At least one true-positive event that must fire and one known-benign event that must not, downloadable as JSON and CSV.
6. **Tune it.** The filter file, with a reason and owner for each exclusion.
7. **Where it breaks.** Field-name differences, lag sensitivity, lookback needs.
8. **By setup.** One short line each: managed (what your vendor probably catches, how to verify), hybrid, roll-your-own.
9. **Response notes.** Blind spots and first steps for the analyst who gets paged (the ADS fields Sigma has no place for).

### Page metadata (front matter)

```yaml
title: Kerberoasting
attack: [T1558.003]
tactic: credential-access
sources: [windows-security-4769]
prevention: true
tests:
  - tests/kerberoasting/tp-rc4-ticket.json
  - tests/kerberoasting/fp-legacy-app.json
owner: "@handle"
last_verified: 2026-12-19
```

## Developer handoff

Build order: content template and test-data format first, then the CSV front door, then the efficacy report. Everything stays in-browser (Pyodide + pySigma) so no customer data leaves the device.

### 1. Test data format

- One folder per technique: `tests/<technique>/` holding `tp-*.json` (must match) and `fp-*.json` (must not match).
- Events in a neutral schema (Sigma field names) plus optional platform-native variants.
- CI runs every rule against its tests on every commit and fails the build on any miss.
- CI also validates ATT&CK IDs, front matter fields, and that every page has at least one TP and one FP.

### 2. CSV front door (“Start with your data”)

- Upload CSV, JSON or NDJSON exported from any SIEM or lake.
- Field check first: show detected columns, map them to Sigma fields (save the mapping as a pipeline file), flag empty or mostly-empty key fields.
- Timestamp check: detect event-time vs ingest-time columns, report the lag distribution (median, p95, max).
- Then run selected rules or the whole library over the data in browser (SQLite backend) and show hits per rule.
- Export results as JSON and as an ATT&CK Navigator layer.

### 3. Efficacy report

- Per technique: Proven (TP fires, FP stays quiet, source present), Hoped (rule exists but untested or source unconfirmed), Missing (no rule or no source).
- Trend over time when the user re-uploads or re-runs (store locally only).
- One-page export for leadership: counts, top gaps, changes since last run.

### 4. Source health checks

- From an uploaded export, baseline events per hour and lag per source.
- Generate Sigma-style or native queries users can schedule in their own SIEM to alert on volume drops, lag spikes and empty key fields.

### Acceptance criteria

- [ ] Home page cards and sidebar list identical pages
- [ ] All technique pages use the nine-section template and front matter
- [ ] Every technique has at least one TP and one FP test, enforced in CI
- [ ] A user can upload a CSV, map fields, see lag stats and run the library without data leaving the browser
- [ ] Efficacy report shows Proven, Hoped and Missing and exports to Navigator
- [ ] Every platform has a page and an equal tab on technique pages
- [ ] Endpoint log source pages exist for Sysmon, Windows Security and auditd

## Phasing and open questions

| Phase | Scope | Done when |
| --- | --- | --- |
| 1. Foundations | Prologue rewrite, First principles, Where your team is, housekeeping fixes | Pitch-ready; site tells the efficacy story end to end |
| 2. Template | Re-template the existing \~60 technique pages; add TP/FP tests and CI | Every existing page passes CI |
| 3. Front door | CSV upload, field mapping, lag stats, in-browser runs | A user tests the library on their own export |
| 4. Efficacy report | Proven / Hoped / Missing, Navigator export, leadership page | One-click report from an upload |
| 5. Expand | Grow to \~100 techniques; endpoint log source pages; remaining platform pages | Library and platform coverage complete |

### Open questions

- Which \~40 new techniques make the cut, and from which incident sources?
- Who reviews the managed-platform pages (CrowdStrike, SecOps, SentinelOne) for accuracy?
- Should test events ship in a neutral schema only, or with native variants per platform?
- Is local-only history enough for the efficacy trend, or is an optional sync wanted later?
- What date is the pitch, and which phases must be live by then?
