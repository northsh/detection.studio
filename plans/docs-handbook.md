# Documentation direction and restructuring brief (2026-12-20)

The user's brief, condensed. It replaces `plans/docs-restructure.md` where they differ.

## Purpose and audience

A practical, opinionated detection engineering handbook, one of the best free resources for learning and practising detection engineering. It should help a competent security engineer become an effective detection engineer, concentrating on what practitioners usually learn through experience. It is useful without Detection Studio; the app is the interactive environment for the concepts.

The reader understands common attack techniques, has investigated security events, writes basic queries in their SIEM and knows programming fundamentals. They have limited experience designing, validating and maintaining detections systematically. Don't teach security fundamentals, Boolean logic, introductory regex, YAML or basic software engineering.

## Central premise

Start from one question: how do you know your detections work? Software engineers answer it with unit, integration and regression tests run on every change. Detection engineering should adopt the same discipline. A detection that compiles, deploys and returns zero results proves little: the behaviour never happened, telemetry isn't collected, a field was renamed, the command line was truncated, the query assumes something wrong, the pipeline changed, an exclusion removes the activity, or events arrived outside the search window. LLM-generated detections make plausible logic cheap; proving it works in an environment stays an engineering problem. State the premise briefly, then move to practical engineering.

## Editorial philosophy

Be selective. Include material that is important, non-obvious or expensive to discover. Ask of every article: what would an otherwise competent security engineer get wrong here?

Worth covering: Base64 substrings changing with position; equivalent Windows switch spellings; fixed-string command-line matching; original filename metadata versus executable names; parent relationships that misrepresent activity; a field present in an event but unavailable to a query; exclusions silently removing coverage; event frequency versus distinct entity counts; ingestion latency gaps between scheduled searches; successful Sigma conversion without equivalent logic; ATT&CK matrices overstating capability.

Leave to existing documentation (link instead): Boolean logic, programming basics, YAML, full Sigma modifier references, generic SIEM tutorials, exhaustive vendor configuration, regex tutorials, Git and CI syntax, generic SOC management.

## Sigma

The common language: express logic once, demonstrate it live, translate it to native languages. Equally useful to someone writing only SPL, Kusto, ES|QL, YARA-L or LogQL. Dedicated introductory Sigma: about half of one article. Introduce features where a problem needs them: `windash` (switch spellings), `base64offset` (encoded substrings), encoding modifiers, filters (environment exclusions), pipelines (field schemas), correlation rules (combining evidence), Sigma Match (testing fixtures). Link to SigmaHQ for the language. Explain why a method works before its Sigma implementation.

## Structure (six sections, Laravel-style progression)

- **Getting Started:** Introduction, Methodology, Using Detection Studio, Your first detection.
- **The Basics:** Windash switches, Base64 offsets, Command-line matching, Executable identity, Process relationships, Field availability, Filtering false positives, Testing detections.
- **Digging Deeper:** Behavioural detection, Thresholds and aggregation, Baselining and rarity, Correlation and sequencing, Context and enrichment, Time and missing events, Detection resilience.
- **Detection Engineering:** Coverage (Scoping ATT&CK, Telemetry requirements, Measuring effectiveness), Data quality (Field mapping and normalisation, Source and field validation), Detection as code (Managing rule packs, Automated testing, Deployment validation), Detection health, Risk scoring and routing.
- **Platforms:** Detection architectures, Splunk, Elastic, Microsoft Sentinel, Microsoft Defender, Google SecOps, CrowdStrike Falcon, SentinelOne, Grafana Loki, SQL data lakes, SQLite, Cloudflare WAF, Log sources (Okta, Microsoft Entra ID, Google Workspace, AWS, GitHub).
- **Techniques:** Initial access, Execution, Persistence and lateral movement, Privilege escalation, Credential access, Evasion and impact, Network and cloud, Identity and SaaS, Linux and containers, Agent-driven intrusions, Advanced tradecraft, Detection research. Keep every technique article.

The changelog moves to the footer or utility navigation. This is a target architecture: no empty articles, no generated filler.

## Getting Started

- **Introduction:** short. Purpose, audience, how to use the interactive examples. No big homepage catalogue.
- **Methodology:** 300 to 500 words. The premise and the software testing analogy; briefly the Pyramid of Pain, behaviour over indicators, automated attacker activity, the risk of unvalidated machine-generated logic, repeatable evidence. No maturity or programme management.
- **Using Detection Studio:** the minimum: editing, conversion, sample events, testing, workspaces, exporting, data handling.
- **Your first detection:** one complete example: pick an activity, examine its evidence, express the logic, introduce Sigma as the common representation, convert to native, test a positive event, test a negative event, show a realistic failure, fix and retest.

## The Basics

Foundational skills that transfer between platforms; articles can be detailed.

- **Windash switches:** the existing article. OS behaviour, where simple matching fails, alternative representations, verifying the logic.
- **Base64 offsets:** the existing article. Alignment, surrounding bytes, character encoding, specificity.
- **Command-line matching:** argument order, quoting, optional whitespace, path forms, token boundaries, truncation, recorded versus interpreted arguments.
- **Executable identity:** filenames, paths, original filename metadata, signatures, hashes, observed behaviour; reliability and limits of each.
- **Process relationships:** direct parents, intermediaries, ancestry, process IDs, lifetime, limits of a single relationship.
- **Field availability:** missing field, unmapped field, empty value, wrongly interpreted value, and how each behaves across query engines.
- **Filtering false positives:** how noise reduction weakens detections: exclusion scope, trusted attributes, environmental assumptions, ownership, testing against excluded activity.
- **Testing detections:** the minimum viable workflow with existing tools: positive, negative, near-miss and regression tests; testing logic versus verifying a deployed detection.

## Digging Deeper

| Article | Question |
| --- | --- |
| Behavioural detection | Which characteristics stay meaningful when the implementation changes? |
| Thresholds and aggregation | What should be counted, grouped and measured? |
| Baselining and rarity | How is unusual activity told apart from ordinary variation? |
| Correlation and sequencing | When do weak observations become meaningful together? |
| Context and enrichment | Which extra information changes an event's interpretation? |
| Time and missing events | How do arrival time, ordering, delays and absence affect logic? |
| Detection resilience | Which assumptions would stop a detection working, and how are they tested? |

Practical decisions and consequences; no general statistics, join or syntax introductions.

## Detection Engineering

A repeatable capability: scoping, evidence, validation, continuous testing.

- **Scoping ATT&CK:** scope ATT&CK to the organisation's systems, threats and trust boundaries (Windows workstations, Kubernetes, AWS, SaaS, Linux servers differ). An Office macro technique is out of scope for a Kubernetes workload assessment but may matter for the administrator workstations that reach it. Steps: assets in scope, threats and attack paths, applicable techniques, detection scenarios, required telemetry, existing controls, evidence of effectiveness, gaps. Keep and adapt the coverage explorer.
- **Measuring effectiveness:** evidence states Applicable, Observable, Implemented, Tested, Validated, Deployed, Verified, Monitored. Rule counts and ATT&CK mappings are not verified protection. Evidence describes exactly what was tested.
- **Automated testing:** existing open-source tools (no new Sigma Match). Layers: static validation, detection unit tests, conversion tests, semantic tests, telemetry validation, deployment validation, end-to-end validation, regression. Say what is shared between platforms and what is environment-specific. Flow: scenario, expected evidence, fixtures, logic tests, conversion, platform validation, deployment verification, alert verification, continuous regression (back to logic tests). Provide a small reference repository or examples with existing tools.
- **Detection health:** telemetry volume, missing sources, field population, parser and schema changes, execution failures, scheduling gaps, alert volume changes, expired exclusions, failed alert delivery. A detection that worked six months ago needs current evidence.

## Platform guides

After the transferable concepts. Each substantial guide explains how to run a query programmatically, read results, validate field availability, test representative events, check a rule is enabled, check it executed, verify alerts, and the API limits, permissions and licensing. Optional applicability metadata per article or section (platform, query language, capabilities). Platform specifics sit beside the general principle; don't duplicate articles per vendor.

## Article design

Often: a reasonable assumption, an example where it fails, the underlying behaviour, a better implementation, interactive validation, remaining limits, platform differences. A guide, not a template. Let the reader discover the problem in the live example before the explanation (edit an event and watch a test fail, change a mapping, add an exclusion that suppresses a positive, move a timestamp past a schedule, drop an event from a correlation, change a coverage scope).

## Requirements

British English, concise technical titles, an experienced audience, no marketing or filler, mechanisms and trade-offs, observations apart from recommendations, authoritative references, the existing practitioner voice. Navigation: six sections, at most two levels, expandable groups, technique categories collapsed, active article and parent highlighted, previous and next, local tables of contents, search and live features kept, public URLs kept or redirected, no placeholders. Migration: reuse articles, promote Windash and Base64 offset into The Basics, fold First Principles material into the engineering articles, keep platform research and conversion findings and the technique library, remove repeated introductions, list missing content before creating it.

## Phases

1. Information architecture: navigation, migration, routes, consolidated introduction.
2. Foundational articles: The Basics around non-obvious problems and live examples.
3. Detection effectiveness: coverage, telemetry validation and testing as one reproducible method.
4. Platform implementation: standard platform guides (native capabilities, testing, verification).
5. Interactive learning: more demonstrations where they help.

## Success

A reader leaves with a scoped view of relevant threats, the telemetry they need, better judgement in detection design, a way to test positive and negative scenarios, a way to validate against their real SIEM, CI integration, a defensible statement of what they can detect, and where coverage is uncertain. The measure: readers can show evidence their detections work, explain why, and notice when they stop.
