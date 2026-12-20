# Documentation restructuring brief (2026-12-20)

The user's brief, kept here so every session works from the same plan. Progress is tracked in AGENTS.md (backlog item 1a).

## 1. Objective

Restructure the documentation at detection.studio/docs into a practical detection engineering handbook. It should have a natural reading progression, inspired by the Laravel documentation, while remaining useful as a technical reference for experienced practitioners.

Detection engineering is the subject. Sigma is the common language used to demonstrate detection logic across platforms. A reader who works only with SPL, KQL, ES|QL, YARA-L or LogQL should find the documentation equally valuable.

Preserve the existing technical depth, interactive examples, research, diagrams and references. Consolidate overlapping material and improve discoverability.

## 2. Final sidebar

Six top-level sections, at most two page levels beneath each. Bold parents in the original are expandable; a parent may be an article or a navigation group.

- **Getting Started:** Introduction, Methodology, Using Detection Studio, Your first detection, Anatomy of a detection, Changelog.
- **Platforms:** Detection architectures, Splunk, Elastic, Microsoft Sentinel, Microsoft Defender, Google SecOps, CrowdStrike Falcon, SentinelOne, Grafana Loki, SQL data lakes, SQLite, Cloudflare WAF.
- **Detection Engineering:** Telemetry (Log collection, Schemas and field mapping, Data quality), Writing detections, Filtering false positives, Testing detections, Measuring coverage, Detection as code (Managing rule packs, Testing and deployment), Detection health, Risk scoring and routing.
- **Digging Deeper:** Behavioural detection, Baselining and statistical detection, Thresholds and aggregation, Correlation and sequencing, Context and enrichment, Time and missing events, Detection resilience.
- **Log Sources:** Identity providers (Okta, Microsoft Entra ID, Google Workspace), Cloud and code (AWS, GitHub).
- **Techniques:** Initial access, Execution, Persistence and lateral movement, Privilege escalation, Credential access, Evasion and impact, Network and cloud, Identity and SaaS, Linux and containers, Agent-driven intrusions, Advanced tradecraft (Volt Typhoon, Midnight Blizzard, Kerberos delegation abuse, Configuration Manager abuse, ESXi ransomware), Detection research (Lateral movement research). Keep every technique article, including ones the brief doesn't list. Don't rewrite technique articles in the restructure.

## 3. Information architecture

| Section | Responsibility |
| --- | --- |
| Getting Started | Introducing the site, methodology and first working detection |
| Platforms | How detection engineering differs between technologies |
| Detection Engineering | Designing, implementing, validating and maintaining detections |
| Digging Deeper | Analytical methods and more sophisticated detection logic |
| Log Sources | Source-specific collection, configuration and limitations |
| Techniques | Applying detection engineering to specific attacker behaviours |

Navigation principles: exactly six top-level sections; at most two page levels; substantial articles with local tables of contents; no separate pages for minor concepts; platform guides stay single articles; navigation groups need no landing page; no duplicate content across sections; keep technique categories; about 40 to 45 non-technique articles.

## 4. Content specification

**Getting Started.** Introduction (purpose, audience, scope, navigation). Methodology (short statement of principles). Using Detection Studio (editor, workspaces, conversion, sample data, sharing, exports, privacy). Your first detection (complete interactive exercise: real event, logic, positive and negative tests). Anatomy of a detection (behaviour, telemetry, conditions, logic, Sigma and native queries). Changelog.

**Platforms.** Each guide explains the platform's engineering model and its implications for writing detections. Detection architectures compares search-driven, schema-driven, endpoint-native, metric-driven and data lake approaches. Splunk: SPL, extraction, CIM, data models, scheduling, acceleration, RBA. Elastic: ECS, mappings, Lucene, KQL, ES|QL, EQL, rule types, exceptions, native coverage. Sentinel: tables, connectors, Kusto, ASIM, analytics rules, watchlists, deployment. Defender: Advanced Hunting, schemas, event relationships, custom detections. Google SecOps: parsers, UDM, YARA-L, correlation, outcomes, testing. CrowdStrike Falcon: telemetry, LogScale, CQL, conversion limits, correlation rules. SentinelOne: Deep Visibility, PowerQuery, STAR rules, conversion limits. Grafana Loki: labels, cardinality, query-time parsing, LogQL, metric queries, recording and alerting rules. SQL data lakes: Athena, Databricks, ClickHouse, schemas, dialects, execution. SQLite: offline analysis, exported telemetry, investigations, timelines. Cloudflare WAF: request and response evaluation, expression conversion, enforcement, deployment.

**Detection Engineering.** Log collection (architecture, agents, forwarding, API polling, streaming, retention, cost). Schemas and field mapping (extraction, normalisation, missing fields, types, nested data, processing pipelines). Data quality (field population, source availability, latency, schema drift, validation). Writing detections (behaviour into conditions, matching, field selection, assumptions). Filtering false positives (exclusions, suppression, exception scope, ownership, expiry). Testing detections (fixtures, positive and negative examples, historical testing, target query execution, validation). Measuring coverage (ATT&CK, telemetry, assets, validated coverage, native platform capabilities). Detection as code (repository structure, version control, metadata, review, reproducibility). Managing rule packs (selecting, pinning, upgrading, local changes, upstream maintenance). Testing and deployment (CI, regression and integration testing, staging, release, rollback). Detection health (source monitoring, execution failures, canaries, production testing, alert delivery). Risk scoring and routing (severity, confidence, precision, asset criticality, entity risk, prioritisation). Telemetry can stay a navigation group; Detection as code is a parent article with two children.

**Digging Deeper.** Behavioural detection (indicators, signatures, stable behavioural characteristics, specificity). Baselining and statistical detection (first-seen, rarity, peer groups, distributions, anomalies). Thresholds and aggregation (counts, cardinality, grouping, ratios, rates). Correlation and sequencing (joins, relationships, ordered sequences, windows). Context and enrichment (assets, identity resolution, external context, threat intelligence). Time and missing events (event time, ingestion time, scheduling, look-back, absence detection, duplicates). Detection resilience (assumptions, blind spots, defensive controls, prevention, continuous validation).

**Log Sources.** Keep the source guides with a consistent structure: collection methods, prerequisites and licences, retention and publishing delays, event categories, important fields, normalisation, collection validation, common detection failures, native controls, references. Add Windows, Linux, network and other cloud articles only when there is material. No empty categories.

## 5. Migration

| Current article | Destination | Action |
| --- | --- | --- |
| Home | Introduction | Simplify, keep useful navigation |
| Prologue | Introduction / Methodology | Condense |
| Introduction | Your first detection / Anatomy of a detection | Split |
| Sigma versus native queries | Anatomy of a detection | Consolidate |
| Pipelines | Schemas and field mapping | Reframe |
| Filter files | Filtering false positives | Reframe |
| Three circles of coverage | Measuring coverage | Keep the interactive diagram |
| Real attacker behaviour | Behavioural detection | Merge |
| Collect on purpose | Log collection | Merge |
| Check fields and sources | Data quality / Schemas and field mapping | Redistribute |
| Write against behaviour | Behavioural detection | Merge |
| Test and measure rules | Testing detections / Measuring coverage | Split |
| Prevent where you can | Detection resilience | Merge |
| Operating model | Detection as code / Detection health | Condense and redistribute |
| Risk scoring and routing | Risk scoring and routing | Keep and refine |
| Rule packs | Managing rule packs | Rename |
| Testing in CI | Testing and deployment | Expand |
| Collecting logs | Log collection | Consolidate |
| SIEM guides | Platforms | Rename and promote |
| Advanced techniques | Techniques | Integrate |
| Technique articles | Techniques | Preserve |
| Changelog | Getting Started | Move |

Keep independently useful material from consolidated pages, remove repeated explanations, keep redirects for public URLs and update internal references.

## 6. Methodology

One article of 300 to 500 words, built on five principles: threat modelling, telemetry, detection logic, validation, maintenance. Include prevention where relevant. Link to the coverage diagram and the engineering articles. Keep implementation detail, operating models, reporting and programme management out of it.

## 7. Sigma usage

Sigma is the common representation. Dedicated introductory Sigma material is about half of Anatomy of a detection: log sources, selections, conditions, basic modifiers, native conversion. Link to SigmaHQ for the specification. Introduce advanced features where the engineering problem needs them: modifiers in Writing detections, filters in Filtering false positives, pipelines in Schemas and field mapping, correlation rules in Correlation and sequencing, metadata in Detection as code, sigma-cli in Testing and deployment, backend limits in each platform guide. Every educational article must stay useful to a reader who writes native queries.

## 8. Platform awareness

A persistent platform selector in the docs (sharing the Studio preference where sensible), default "All platforms". It drives default live-example output, platform notes, implementation sections, recommended reading and search ranking. Universal content stays visible. Avoid badge collections. Distinguish platform from query language (elastic: lucene, kibana-kql, esql, eql; microsoft: sentinel-kusto, defender-kusto; splunk: spl; google-secops: yara-l; grafana: logql). Only expose conversion targets the app supports.

Article and section metadata: `scope` (universal, conditional, platform-specific), `topics`, `implementations` (such as `splunk.spl`, `elastic.esql`, `microsoft.kusto`, `google.yaral`, `grafana.logql`). Prefer conditional sections over hiding articles. Example: Schemas and field mapping explains field resolution generally, then per language (SPL missing extractions, Lucene unmapped fields, ES|QL column verification and unmapped-field behaviour, Kusto schema resolution and nulls, YARA-L UDM validation, LogQL query-time extraction and parse errors, SQL column validation and nulls), and distinguishes unknown, unpopulated, wrongly typed and wrongly normalised fields. Verify every language claim against vendor documentation and reproducible examples.

Explain native platform capabilities and their limits (Elastic's MITRE coverage view, Splunk ES RBA, SecOps historical rule testing, Sentinel scheduling, Defender custom detections, Grafana evaluation and no-data handling) before asking readers to build their own. Treat Grafana Loki as a first-class platform.

## 9. Technical correctness

- Coverage: distinguish a rule existing, enabled, mapped to ATT&CK, telemetry available, tests passing, target query validated, production execution and alert delivery. Don't call a technique proven because a fixture passes and a source arrives.
- Prevention: separate successful prevention, successful activity and disabled controls.
- Risk scoring: present formulas and thresholds as example operating models; explain sample sizes, unknown precision, calibration and high-impact cases.
- Exception expiry: CI flagging an expired exclusion doesn't remove it from production; document removal, redeployment and verification.
- Backend compatibility: record versions, method, sample size and limits; separate successful conversion from semantic correctness.
- Product limits: verify licences, retention, version behaviour and feature availability against current official docs. Resolve the Entra ID retention inconsistency.

## 10. Editorial standards

Audience: detection engineers, analysts, security and platform engineers, SREs. British English, sentence case titles, descriptive headings, direct explanations, realistic examples, facts separated from observations and recommendations, explicit limits, primary references. Avoid marketing, dramatic intros, rhetorical questions, basic security explainers, learning objectives, summaries, repeated recommendations, maturity frameworks, unsupported absolutes, pages for minor concepts, and vendor behaviour presented as universal. Flexible article pattern: engineering problem, telemetry, detection logic, worked example, validation, failure modes, platform considerations, references. Short articles stay short.

## 11. Navigation and UX

Keep the visual identity. Compact persistent sidebar, six separated groups, expandable second level, independent parent links and expand controls, auto-expanded active parent, technique categories collapsed by default, active highlighting, persistent expansion state, previous and next links, breadcrumbs, local tables of contents, full-text search (technical terms, field names, error messages), reading times and updated dates, responsive mobile navigation, keyboard access. Keep live editors, diagrams, conversion, test events and Studio links. Avoid repetitive cards, badges, decorative callouts and large intros.

## 12. Phases

1. Navigation and migration: inventory, six-section sidebar, expandable second level, migrate and consolidate, short Methodology, platforms higher, redirects, internal links, search and reading order, keep every technique.
2. Editorial restructuring: reframe Sigma-specific articles around engineering problems, consolidate duplicates, apply the structure and conventions, fix the correctness issues, standardise platform guides, list missing material.
3. Platform awareness: metadata, persistent preference, live examples follow it, conditional guidance, comparative examples.
4. Content expansion: missing engineering articles, Digging Deeper, platform comparisons, reproducible compatibility examples, verified claims.

No empty articles, unfinished landing pages or placeholder links at any point.

## 13. Acceptance criteria

Six top-level sections; at most two levels; every technique reachable; no broken public URLs, internal links or anchors; no duplicate sidebar entries; no placeholders; Methodology 300 to 500 words; Sigma instruction consolidated and contextual; live examples work; platform behaviour accurately distinguished; platform selection keeps universal content; search indexes the new structure; navigation works on desktop and mobile; build, lint and tests pass; remaining gaps documented.
