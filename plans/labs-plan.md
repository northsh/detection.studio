# Detection Studio: content and code review, and the labs plan


## Summary

The technique pages already follow a repeatable pattern, and the repo already has the machinery for a test-driven library. What’s missing is the layer that would make it an open labs project: recorded telemetry, rules as standalone files, and CI that proves every page’s rules still behave.

**Where it stands today (repo checked 2026-12-19):** 64 technique pages, 278 live Sigma blocks, 1,208 labelled test events, 90 filter files and 60 sourced field notes. The test events are hand-typed, though, and CI doesn’t grade them on most pages.

**Top five moves**

1. **Grade every page’s test events in CI.** The rsigma WASM evaluator is already built in CI, so run all 1,208 events headlessly and fail the build on a wrong result.
2. **Move rules and tests out of markdown into files.** Keep a `rules/<technique>/` folder with the rule, filters, tests and a manifest. Pages pull from it, and it becomes the open rule pack.
3. **Replace UNVERIFIED.md with a source registry.** It holds about 270 unverified claims, mostly because research ran where vendor sites were blocked. Track each claim’s source and status per page, show a badge, and run verification from a network that can reach vendors.
4. **Add a “Logs you need” section to every technique page.** Cover the audit policy, GPO path or audit-policy YAML that makes the event exist. Kerberoasting and Kubernetes both lack it today.
5. **Build Labs as a config matrix, not just a dataset.** Run the same Atomic, Stratus or Dorothy scenario under several logging profiles, publish the raw telemetry plus a diff of what each setting changed, then generate and validate rules from it. Recording each attack under several logging setups is what would set this apart from the existing public attack datasets.

## Technique pages

Pages reviewed: Kerberoasting, Kubernetes exec and privileged pods, MFA push fatigue, and Volt Typhoon (Advanced). The pattern is strong and consistent. The gaps are the same on every page, so one template change fixes them all.

### What works

- **A teaching arc.** “Do this” checklist, a rule with a deliberate flaw, the fix, a filter file, then severity, hunting tips, a table of related Sigma rules and references. Kerberoasting is the model: the first rule filters on the requester and misses a roast run as SYSTEM, and the reader fixes it.
- **Self-testing examples.** Each live rule carries labelled events (`_expect`, `_note`) and shows “N/M as expected”.
- **Real depth on evasion.** Orpheus and Rubeus flags on Kerberoasting, WebSocket exec and AKS `kube-audit` versus `kube-audit-admin` on Kubernetes.

### Gaps that repeat

| Gap | Seen on | Fix |
| --- | --- | --- |
| No collection prerequisites | Kerberoasting has no audit subcategory or GPO path; Kubernetes explains audit levels but gives no policy YAML | A “Logs you need” section with the exact setting, path and a check that it’s on |
| Hand-typed test events only | All pages (the site’s own Methodology page says typed events only prove a rule matches your guess) | Link recorded Labs events next to typed ones once they exist |
| Two languages dominate | 250 blocks target Splunk and 247 ES\|QL, 132 Kusto; LogScale 5, SecOps 3, SentinelOne 4, Loki 6 | Add at least one managed-platform target per page through the template |
| No Atomic Red Team link | 8 pages mention Atomic Red Team; no technique page names the atomic test that exercises it | An `atomics:` front-matter field and a “Test it” line |
| Lab plans without a lab | Volt Typhoon lists commands and expected telemetry, but no OS build, audit config, capture method or owner; it names `vt_*` rules not defined on the page | Lab plans point at a Labs scenario file (below) |
| Claims that age | Kerberoasting says Microsoft “plans” a default change “by mid-2026” on a page updated December 2026 | A Vale rule for future-tense dates, plus a `last_verified` field |
| Unsettled facts | MFA fatigue’s event table names `deny_push` while its rule keys on `auth_via_mfa`; Okta push semantics are listed as resting on memory | Resolve from a recorded Okta run (Dorothy on a developer tenant) |
| Half-finished usefulness pass | About 30 deeper pages and six SIEM guides are listed as not yet reviewed in the backlog | Finish that pass inside the template migration |

## Codebase

The app is well built and has unusually good checks for a docs site. The weak spot is that the docs’ own rules and tests live only inside markdown, and most of them are never graded in CI.

### What’s there

- Vue 3, Vite and vite-ssg on Bun. pySigma runs in the browser through Pyodide (`packages/pysigma-node`), and the rsigma WASM evaluator grades test events.
- Markdown extensions do the heavy lifting: `sigma live` blocks, `json events` with expectations, `yaml filter` and `yaml pipeline` fences, `[!FIELD]` callouts, and components such as `TechniqueIndex` and `CoverageExplorer`.
- CI runs Vale prose lint, type checks, about 2,200 unit tests, the WASM Rust tests, a full prerender build and sharded Playwright tests. PR previews deploy to GitHub Pages.
- `examples/sigma-ci` and `examples/coverage` already show rules as files with attack and benign JSONL tests.

### What to change

| Issue | Detail | Recommendation |
| --- | --- | --- |
| Page events aren’t graded in CI | `tests/docs.spec.ts` covers a few pages; the rest rely on running `scripts/docs-check.cjs` by hand against a dev server | A `bun test` suite that extracts every live block (the `extractExamples` code exists), evaluates its events with the rsigma WASM already built in CI, and fails on a wrong `_expect`. A Python job converts each final rule with sigma-cli on every pinned backend |
| Correlation thresholds aren’t evaluated | rsigma skips correlation thresholds, so spraying, MFA fatigue and Volt Typhoon count rules are never proven | Run correlation rules against real Elasticsearch and SQLite in CI, as `/docs/ci` already teaches |
| Rules live only in prose | 278 live blocks, 130 with a stable `id`; nothing a reader can `git clone` and deploy | `rules/<technique>/{rule.yml, filters/, tests/, manifest.yml}`; pages embed with `sigma live src=...`; teaching rules with a deliberate flaw stay inline |
| Verification debt in one file | UNVERIFIED.md is 474 lines across 33 sections | Per-page `sources.yml` with a status per claim; a badge on unverified pages; a weekly job from an unblocked network |
| The backlog lives in AGENTS.md | 35 KB file mixing agent rules with a long open backlog, including upstream Kusto, Loki and Splunk backend bugs | Move the backlog to issues and keep AGENTS.md for conventions; file the backend bugs upstream |
| Front matter is thin for Labs | `icon`, `title`, `description`, `badges`, `attack` | Add `sources` (log source and event IDs), `config` (settings needed), `atomics`, `datasets`, `owner`, `last_verified` |
| Repeated markup | The “Do this” checklist is hand-written on 94 pages | A `<DoThis>` component fed from front matter, so it can also feed the efficacy report |

## Scaling the pattern

You already have a working research-to-page loop: agents read posts and rule repos, draft a page on the template, and list what they couldn’t check. To grow from about 60 to 100 or more pages, make each step a file and a CI check, so quality holds as volume grows.

1. **Intake.** One `sources.yml` per technique: URL, publisher, date, kind (vendor, research, government, rule repo), a snapshot hash and a status of `verified`, `summary-only` or `memory`. This replaces UNVERIFIED.md and feeds the References component that already exists.
2. **Corpus.** Make the rule corpus reproducible. Today eight rule repos are cloned into a scratch folder by hand. Add `scripts/sync-corpus` with pinned commits, extending `generate-sigma-index.ts` beyond SigmaHQ, so the “Sigma rules on GitHub” tables are generated and re-checked, not typed.
3. **Draft.** Agents write to the template: front matter, “Do this”, Logs you need, the teaching rule, the final rule as a file, tests and a filter. A draft PR is labelled `draft:agent`.
4. **Verify.** A second pass from a network that can reach vendor docs, or a browser, flips claim statuses. A page can’t leave draft with any `memory` claim, or with `summary-only` claims in a callout or rule.
5. **Prove.** CI grades the events, converts the final rule on every target and checks ATT&CK IDs. Once Labs exists, it also replays the recorded datasets.
6. **Refresh.** A monthly job re-checks links, re-runs the corpus sync, flags pages past `last_verified` plus 180 days, and opens an issue per stale page.

The same loop covers write-ups of new research: a new blog post becomes a `sources.yml` entry, a diff to an existing page, or a new page. Each step is reviewable, and a human signs off before merge.

## Open labs

Run each attack scenario under several logging profiles and publish the difference. Splunk’s attack\_data (Apache 2.0, organised by ATT&CK technique and tool, over 9 GB in Git LFS) and the OTRF Security Datasets already publish recordings. Neither shows how a setting changes what gets logged. That is the gap Labs can own.

*Diagram: One scenario, many logging profiles: the telemetry diff is the product (Labs pipeline · scenario to proven rule)*

The profiles box feeds every run, and the telemetry diff is the new output. The diff answers questions such as what disappears when command-line auditing is off, or what Kubernetes `Metadata` level drops compared with `Request`.

### Scenario sources by platform

| Platform | Attack tool | Profiles to compare |
| --- | --- | --- |
| Windows and AD | Atomic Red Team (Invoke-AtomicTest) | Default audit policy; recommended audit policy with 4688 command line and 4104 script blocks; plus Sysmon with two community configs |
| Linux | Atomic Red Team | auditd rules sets; with and without Sysmon for Linux |
| Kubernetes | Stratus Red Team (Kubernetes and EKS techniques); Atomic Red Team in a pod, as Falco’s guide does | Audit policy at `Metadata` versus `Request`; AKS `kube-audit` versus `kube-audit-admin` |
| Okta | Dorothy, on a free Okta Developer Edition tenant | Okta System Log via API versus Log Streaming |
| AWS, Azure, GCP, Entra ID | Stratus Red Team | CloudTrail management only versus data events; diagnostic settings on or off |
| EDR and managed SIEM | Same scenarios | One profile per vendor, published only where the licence allows it (check terms first) |

### What each run publishes

- `scenario.yml`: tool, test ID, commands, ATT&CK IDs, cleanup.
- `profile.yml`: OS build, agent versions, audit policy export, Sysmon config hash, audit-policy YAML.
- `dataset.yml`: compatible with Splunk attack\_data’s descriptor (author, date, environment, technique list, files with sourcetype), plus a profile ID and a window for the attack and the baseline.
- Raw logs as JSONL and the original format (EVTX, audit JSON), the telemetry diff as markdown, and an ATT&CK Navigator layer per profile.
- Licence: CC BY 4.0 for data and Detection Rule License or MIT for rules, chosen before the first release.

## Generated Sigma and validated Splunk and Elastic detections

Generate candidate rules from the recordings, but publish only those that pass four gates. A generated rule is a draft until it is proven on recorded data in a real SIEM.

### How candidates are made

- Compare each attack window with a baseline window from the same host and profile. Keep fields and values that appear only during the attack and survive across profiles.
- Seed the draft from the scenario’s command and the technique page’s teaching rule, then have an agent write a behaviour-based rule (parent, image, original file name, registry path) rather than the exact command string.
- Write filters from the benign corpus, each with a reason and an owner.

### The four gates

| Gate | Pass condition | Runs on |
| --- | --- | --- |
| Recorded true positives | Fires on every recording where the profile logs the event; the expected misses match the telemetry diff | rsigma in CI; correlation rules on Elasticsearch |
| Benign corpus | Zero hits on lab background noise and public benign sets | SQLite or DuckDB in CI |
| Conversion | Clean output on every pinned backend, with no unmapped fields | sigma-cli in CI |
| Live SIEM | The recording is replayed into a real Splunk and a real Elasticsearch, and the converted search returns the expected alert | Containerised Splunk and Elasticsearch in a nightly job |

### Status and publishing

- Statuses: `generated`, then `validated` after all four gates, then `reviewed` after a human sign-off. Only `reviewed` rules ship in the open rule pack. `validated` rules ship as experimental.
- Each published rule carries the dataset IDs it was proven on, so anyone can replay the proof.
- Validated Splunk searches ship as `savedsearches.conf` stanzas, and Elastic rules as `siem_rule_ndjson`, both converted by the formats the Studio already supports.
- Contribute strong rules upstream to SigmaHQ with the recording attached.

## Roadmap

| Phase | Scope | Done when |
| --- | --- | --- |
| 1. Prove the docs | CI grades all page events; sigma-cli converts every final rule; Vale rule for dated future tense | A wrong `_expect` on any page fails the build |
| 2. Rules as files | `rules/` folder with manifests; pages embed by `src=`; richer front matter; `<DoThis>` component | The rule pack can be cloned and run with sigma-cli |
| 3. Source registry | `sources.yml` per page; UNVERIFIED.md migrated; corpus sync script; verification run from an unblocked network | No page in `memory` status outside drafts |
| 4. Labs v1: Windows and AD | AD lab as code; 20 Atomic tests × 3 Windows profiles; datasets published; Logs you need sections filled from the diffs | 20 technique pages link a recording and a telemetry diff |
| 5. Labs v2: cloud and identity | Kubernetes (Stratus × audit levels), Okta (Dorothy on a developer tenant), AWS (Stratus × CloudTrail settings) | Identity and cloud pages link recordings |
| 6. Generated and validated rules | Candidate generation, four gates, nightly Splunk and Elasticsearch replay | First `reviewed` rules published with dataset IDs |
| 7. Vendor runs | EDR and managed-SIEM profiles, after licence review | Per-vendor diffs where licences allow |

### First steps

- [ ] Write the CI test that grades every page’s events (the extraction code and the WASM build already exist)
- [ ] Draft the scenario and dataset manifest schemas, compatible with Splunk attack\_data’s descriptor
- [ ] Pick the first 20 techniques for Labs v1 (the credential access and persistence pages have the richest teaching rules)
- [ ] Move the AGENTS.md backlog into issues

## Sources

- Repository: [northsh/detection.studio](https://github.com/northsh/detection.studio), commit 3cb2088 (19 December 2026): README, AGENTS.md, UNVERIFIED.md, `src/docs/pages`, `.github/workflows/deploy.yml`, `examples/`
- Pages read: [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting), [Kubernetes exec](https://detection.studio/docs/deeper/kubernetes-exec), [MFA push fatigue](https://detection.studio/docs/deeper/mfa-fatigue), [Volt Typhoon](https://detection.studio/docs/advanced/volt-typhoon)
- [Splunk attack\_data](https://github.com/splunk/attack_data)
- [Splunk security\_content](https://github.com/splunk/security_content)
- [Stratus Red Team](https://github.com/datadog/stratus-red-team)
- [Elastic: Testing Okta visibility with Dorothy](https://www.elastic.co/security-labs/testing-okta-visibility-and-detection-dorothy)
- [LimaCharlie: Purple teaming Okta detections](https://limacharlie.io/webinars/purple-teaming-okta-detections-with-limacharlie)
- [Red Canary: Atomic Red Team adds cloud and container tests](https://redcanary.com/blog/art-cloud-containers/)
- [Falco: Atomic Red in Kubernetes](https://falco.org/blog/falco-atomic-red)
- [MSTICPy: OTRF Security Datasets](https://msticpy.readthedocs.io/en/stable/data_acquisition/MordorData.html)
