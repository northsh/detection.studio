# AGENTS.md

Notes for the next agent working on detection.studio. Read this first, then the user's latest message.

## Working with this user

- **An interruption is not a cancellation.** When the user stops you mid-task, they are adding instructions. Keep everything they asked for on the backlog below and finish it, unless they explicitly say to drop something.
- **Write every request down here** (see "Backlog") as soon as it arrives, so nothing is lost between sessions.
- **Do not create pull requests.** Push directly to `main` (it deploys via `.github/workflows/deploy.yml`) and to the session branch you were given. The remote prints "Changes must be made through a pull request"; that is a bypassed warning, not a failure.
- **Don't push unfinished work to main.** Commit it as `WIP:` on the session branch only. Anything on the branch reaches main with the next `git push origin HEAD:main`, so finish or drop WIP commits before pushing to main.
- **Commit trailer:** use the attribution lines the session gives you.
- **Keep the user's email and other personal details out of** commits, pages and external requests.
- **Never commit `src/templates/__tests__/zzcases.integration.test.ts`.** It is a local scratch harness.
- **Don't publish attacker IPs you haven't verified.** Use the documentation ranges instead: 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, with example.com and contoso-style names.
- **Long-running subagents frustrated the user** (one ran for an hour on one page). Give each agent a word budget and a time limit, and have it hand back what it has. Verify live blocks once, at the end, not after every edit.

## The app

- **Stack:** Vue 3, Vite 8, vite-ssg, Bun, Tailwind v4 and reka-ui/shadcn-vue.
- **Converter:** pySigma in Pyodide via `packages/pysigma-node`.
  - The target registry is `packages/pysigma-node/src/targets.ts`, with exact `requirement`s and a `stack` per target.
  - App names and icons are in `src/types/SIEMs.ts`.
  - After changing the package, run `bun run build:lib`.
- **Elasticsearch backend 2.3.0:** ES|QL output wraps fields in `to_lower` and lowers values (regexes stay case-sensitive without `|i`). Lucene still compares `keyword` fields exactly; EQL ignores case.
- **Evaluator:** rsigma WASM (`rsigma-wasm/`).
  - It does not evaluate correlation thresholds.
  - It ignores `scope` and `rule_attribute`; the docs work around this with a `resolveRuleAttributes` shim.
- **SIEM picker:** `src/components/SIEMSelector.vue`. It groups Splunk, Elasticsearch and Grafana; every other vendor goes in the "other" list.
- **Studio sidebar docs:** `src/components/SidebarDocs.vue` plus `src/lib/relevantDocs.ts`. It suggests pages from the selected target, the rule's content, and the pipelines and filters in the workspace. Only pages listed in `src/docs/nav.ts` are suggested.
- **Base path:** production is served from `/`. Pull request previews on GitHub Pages build with `VITE_BASE=/<repo>/pr-<n>/`. Write public asset URLs and fetches as `${import.meta.env.BASE_URL}...`, never as a hard-coded `/...`. Markdown links and `<img src="/...">` in templates get the base at build time.
- **PR previews:** the `preview` job in `.github/workflows/deploy.yml` pushes each same-repo PR's build to `pr-<n>/` on the `gh-pages` branch and comments the link. `preview-cleanup` deletes it when the PR closes. GitHub Pages must be set to deploy from the `gh-pages` branch (repository Settings, Pages).
- **Theme:** an inline script in `index.html` sets `dark`/`light` before first paint, from the `settings` key in localStorage. Keep it in step with `SettingsStore`.

## Checks

| What | Command |
| --- | --- |
| Types | `bun run typecheck` |
| Unit tests | `bunx vitest run` (about 1,700 tests, a few seconds) |
| Prose | `vale src/docs/pages`. CI downloads Vale 3.9.1. Errors (dashes, filler words) fail CI; warnings are annotations |
| E2E | Push and let GitHub Actions run it (the user's preference: lean on CI, don't run browser suites locally). Locally: `bunx playwright test tests/<file> --trace off --reporter=line` |
| Build | `bun run build` (vite-ssg prerenders every docs page) |
| One docs page's live blocks | `node scripts/docs-check.cjs /docs/<page>` with the dev server running |

- **ATT&CK data:** Locally, the ATT&CK download needs `set_url` to raw.githubusercontent.com (the github.com URL returns 403 through the proxy, and pySigma then reports every tag invalid).
- **The CI example** in `examples/sigma-ci/` runs in Actions through `.github/workflows/sigma-example.yml`. Its steps must stay identical to `examples/sigma-ci/.github/workflows/sigma.yml` and to the workflow shown on `/docs/ci`.
- **E2E is only for conversion and evaluation** (Pyodide, rsigma WASM) that a unit test cannot reach. The user asked for every other browser check (layout, nav, theme, menus, mobile widths, sidebar) to be removed; don't add new ones. Check visuals with a one-off screenshot instead.
- **E2E in a cloud container:** start a dev server with `bunx vite --port 5199 --strictPort` and set `PLAYWRIGHT_PORT=5199`. Launch Chromium from `/opt/pw-browsers/chromium` with the HTTPS proxy, bypassing localhost.
- **Fast verification:** to check a conversion, run pySigma or sigma-cli locally (pip install the backend versions pinned in `targets.ts`). It takes seconds, where a browser check takes minutes.
- **Network:** many vendor docs hosts are blocked in the cloud container (learn.microsoft.com, docs.splunk.com, elastic.co, developers.cloudflare.com, redcanary.com, thedfirreport.com, cisa.gov, attack.mitre.org). Use the vendors' doc sources on raw.githubusercontent.com instead (MicrosoftDocs/*, elastic/docs-content, cloudflare/cloudflare-docs, splunk/security_content, Azure/Azure-Sentinel, mitre/cti). Say so when a fact rests only on search summaries.

## Docs (`src/docs`)

- **Audience:** staff and senior detection engineers protecting their organisation. They are smart and short of time: respect it, always. No duplication across pages, no explaining what they already know.
- **Scope:** detection engineers who want to understand their query languages, quirks, tips and tricks. The docs are not a manual for the app; they use the app's live conversion as a teaching tool.
- **Pages:** markdown in `src/docs/pages/**`, routed at `/docs/<path>`. Pages have short sections and one narrative each. Digging deeper is one technique per page (the user's request). Nav (user's order): Prologue, Getting started, Basics (pipelines and filters as separate pages), Methodology (architectural: Pyramid of Pain, scoring, baselines, weak signals, anomaly scoring), Running detections, then a "Digging deeper" section of actionable techniques, one per page, in broad, uneven third-level groups (Execution, Persistence and lateral movement, Credential access, Evasion and impact, Network and cloud, Agent-driven intrusions), then the SIEM guides. Merged-away paths live in `REDIRECTS` in `src/docs/nav.ts`, which `main.ts` turns into redirect routes: add an entry whenever a page is merged or moved. Nav order, groups, accents and icons are in `src/docs/nav.ts`; icon keys are in `src/docs/icons.ts`.
- **Frontmatter:** `icon`, `title` and `description` (no `": "` inside it), plus optional `badges`.
- **Markdown extensions** (`src/docs/markdown.ts`):
  - ` ```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="5-9" ` gives an editable rule converted live. `target@pipeline` picks a built-in pipeline.
  - ` ```json events ` gives test events. Each can carry `"_expect": true|false` and `"_note"`. The bar shows "N/M as expected".
  - ` ```yaml pipeline [target=x] [focus=] ` is a page pipeline. With no target it applies to every target and to the event evaluation. A pipeline with `allowed_backends` is skipped for other targets.
  - ` ```yaml filter [focus=] ` is a Sigma filter file applied to the rule.
  - Live fence flags: `tutorial` (no Open in Studio) and `stacked` (every target's query below the rule).
  - ```` ```diff [file.yml] ```` highlights the file's language and marks changed lines.
  - Callouts: `> [!NOTE|TIP|WARNING|DANGER|TASK] Title` and `> [!FIELD] Source, year` (a sourced field note).
  - Global components can be used in markdown: `Card`, `Cards`, `Steps`, `CodeGroup`, `IngestLagDiagram`, and the explorables `Base64Explorer`, `CidrExplorer`, `CorrelationExplorer`, `CoverageExplorer` and `PyramidExplorer`, plus `TechniqueIndex` (reads `attack:` frontmatter) and `SiemIcons ids=... note=...` (`src/components/docs/explorables`, with logic and tests in `src/lib/explorables`).
  - `## References` lists become link cards, so give each item exactly one link (a unit test enforces this).
- **Per-rule settings:** pySigma keeps unknown top-level rule keys as `custom_attributes`; a `template` postprocessing step reads them with Jinja (`rule.custom_attributes.get(...)`, `pipeline.vars`). Postprocessing runs after the output format: in Splunk `savedsearches` it sees the whole stanza, in Elastic `siem_rule*` a dict (templates break it).
- **Cloudflare deploys with Terraform.** The Studio opens the Cloudflare target in the backend's `terraform` format (`DEFAULT_OUTPUT_FORMATS` in `src/types/SIEMs.ts`). Backend 0.2.0 takes each rule's action from a `cloudflare_action` key (default `rule_action`, `log`) and writes one grouped `cloudflare_ruleset`; it has no `skip`, so `/docs/edge/cloudflare` excludes the uptime monitor with a `rules: any` filter. Rules are emitted in input order, so pass `rules/*.yml` for a stable order. Provider 5.30's plan runs a `dry_run=true` API call, so the plan token needs WAF edit rights. `registry.terraform.io` is allowed here, api.cloudflare.com is not, so only `terraform validate` can run in the container.
- **E2E network cache** (`tests/test.ts`) keeps Pyodide and wheels only. It used to cache pypi.org's index too, which hid newly published backend versions.
- **Known limitation:** `LiveDetection` appends page pipelines after built-in ones and ignores `priority`. A page pipeline therefore cannot pre-map fields before a built-in pipeline runs.
- **Tests that pin docs behaviour:** `tests/docs.spec.ts` checks live blocks on the home page, pipelines/filters and pipelines/index (strict mapping, and the per-rule custom attribute template). Read it before changing a live block it covers.

### Writing style (the user's rules)

- **Cross-link.** Link a topic at its first mention on a page when another page covers it.
- **No AI-isms in design either.** No pastel multi-colour chips, rounded-full pill badges, tinted row backgrounds, glows or an icon on every line. Use type, weight and plain words; keep colour and icons for what is wrong or needs action.
- **Respect the reader's time, always.** Say each thing once, on one page, and link to it everywhere else. Cut any sentence a senior engineer would skip.

- **Write for people using the docs, not a textbook.** Less prose overall. Lead with the example, the command or the diagram. Use tables and short lists where a paragraph would only enumerate.
- **Show it done instead of saying it can be done.** For example, the Cloudflare page should show a real automation that takes a folder of Sigma rules into Cloudflare with block, challenge and log actions.
- **Link to one proven page instead of re-explaining.** CI, testing and deploying each get one example-led, diagram-led page, and other pages link to it with one command.
- **No AI-isms:** no em or en dashes, no filler words (crucial, leverage, seamless, delve), no hedges (very, really, simply, basically, actually), no slogan or fragment sentences, and no "not X but Y" constructions.
- **Balanced paragraphs** of 2 to 4 sentences that give context, then the problem, then the solution.
- **Titles and headings:** short and plain, 2 to 6 words.
- **Get the reader to fix things.** Write broken exercises with a "Before reading on, try to..." prompt, then the fixed version.
- **Use filter files a lot.** They are one of Sigma's main selling points.
- **Be opinionated.** Present real disagreements fairly, with links, then say what you would do.
- **Verify every fact and link.** Never hand-write a query and claim a backend produced it.

## Backlog (requests not done yet)

Keep this list current. Remove items only when they are shipped.

0. **Voice-memo review follow-ups (2026-12-18).** Shipped: coverage diagram, technique index with ATT&CK IDs, stacked and tutorial live blocks, events bar icons, the unfinished notice, callout colours, diff YAML, the ES|QL pipe, vendor language labels, and the AWS-based Getting started page. Still open: the CardinalOps "12% of rules never fire" figure (search summaries only, not published), and checking the new pages on mobile.
0a. **Voice memos 3 and 4 (2026-12-18).**
   - Site-wide:
     - No monospace outside code boxes: not on diagrams (`Flow`), tabs (`rule.yml`) or badges. Diagrams need a minimum font size and more icons. Flow's push/pull mode is a greyscale badge.
     - Prefer system diagrams (a host box containing the event log and the agent, posting to Elasticsearch) over logical 1-2-3 chains, and keep separate systems (S3, Elasticsearch) as separate boxes.
     - Every unfinished exercise gets a subtle orange ping.
     - On mobile, Open in Studio is an icon-only arrow. Remove the empty space under each converter output.
     - Spell out acronyms at first use on a page, IOC (indicator of compromise) and CTID among them, with a CI check.
     - Show how to install Sigma (`uvx --from sigma-cli sigma`, or `pipx install sigma-cli`) at its first command. Add a big callout on the Prologue and Getting started to follow along in the Studio.
     - Link out to the Sigma docs with cards. The docs are "how do I build a SOC from scratch as a detection engineer", not a Sigma manual.
     - More casual, natural English. Avoid "One attack, three rules"-style phrasing.
   - Nav: Log sources before Pipelines and Filters. Lighten the Basics purple.
   - Pipelines:
     - Drop the "exclusions go in filters" aside and the Pipeline order section (link to the Sigma docs).
     - Mapping fields: contrast Splunk and Elastic for certutil.
     - Field-list mappings: say why, and give a jq script that writes a blank pipeline to fill in.
     - "CommandLine with no capital L" is too subtle; make the broken field obvious.
     - Cap the height of built-in pipelines and quieten the "Python steps not shown" notice. Comment the allow-list YAML.
     - Split per-rule settings into a Splunk example and an ECS example.
     - Rework the folder-of-rules table, and mention exporting from the Studio.
   - Filters:
     - No header tags. Title it in plain English ("Filtering out false positives"). Filter front and centre; drop the pipeline from the domain-admins example.
     - Active, human wording ("In our environment...").
     - Shorter event notes; less bulky on mobile.
     - Collapse "checking filter IDs" and "filter, pipeline or rule".
     - Add a creative use: an expiring filter (valid until a date) as a silence. Note that filters on many rules are coming to the Studio.
   - Log sources: much deeper and top to bottom.
     - Windows audit setup, Sysmon (many run Florian Roth's sysmon-config; adapt it, AI helps), more field notes, spacing and icons, and the diagrams collapsible.
     - Cards out to Splunk UF/HF and Elastic Agent, then syslog (UDP/TCP, best practice, common failures), API/HTTP sources, and cloud audit logs: push/pull to a bucket, retention, re-ingest after failures, and hunting in SaaS apps such as Okta.
     - Note that cloud SIEMs are not the focus. Rebalance the Filebeat pitfalls table.
   - The Pyramid of Pain (method/index):
     - Title with "The". Simplify the explorer, or replace it with prose and a static diagram showing fragility per layer.
     - Add an opinion box: AI-driven attacks push detection toward TTPs, which also range from high to low fidelity.
     - Reorganise the page. Don't flag the hash test as Missed (the reader isn't meant to fix it). Show pyramid position with a small icon by each heading instead of a section per level.
     - IOCs: don't claim Sigma has no expiry or confidence (it has severity); most SIEMs lack lookup tables, though Splunk and Elastic can feed IOCs from lookups or subsearches.
     - Link the bit rule to testing with your own logs (CI). Rewrite "Run both rules..." naturally: arranging them is your call.
0b. **Voice memo 5 (2026-12-18).**
   - Scoring rules: fold a short version into the bottom of the Pyramid of Pain and drop the page (redirect). Skip the MITRE-heavy detail. Cite detection governance from ASD, NIST or similar agencies only if verified.
   - Baselining:
     - Natural subheadline ("Not every rule fires the same in every organisation...").
     - An opinion section with a diagram from suspicious (left) to malicious (right): only targeting malicious misses things, and a tuned suspicious-behaviour approach can still have few false positives with care.
     - Open pages with a short "Context" line. Add a callout explaining rundll32 (legitimately common, also abused). Colour the long-tail table if it helps.
     - No editorialised, news-style headings such as "The broken baseline".
   - CI (Vale): flag two-word sentences, and remove all semicolons.
1. **Less prose on the unmerged pages.** The merge cut the docs from about 75,000 to 45,000 words. Still to trim in the same style (a "Do this" block, then the example, then only what is needed): splunk/tuning, elastic/tuning, packs/managing, deeper/spraying, deeper/egress, loki, sqlite, edge/cloudflare.
2. **Deploying page:** one section per target, each with the real converted output and the command that ships it:
   - Splunk `savedsearches.conf`
   - Elastic `siem_rule_ndjson` import
   - Sentinel and Defender custom detections
   - Cloudflare Terraform (link to `/docs/edge/cloudflare#deploy-with-terraform`)
3. **Unverified facts on the PR #126 Digging deeper pages** (vendor hosts were blocked; verify from the originals):
   - Sysdig "AI agent at the wheel" (May 2026): marimo CVE-2026-39987, eight SSH sessions, 12 calls across 11 IPs in 22 seconds, the langflow-style schema (machine-speed, lineage, identity-grouping, hallucinations, weak-signals).
   - Elastic Security Labs "36 hours, no isolation" and the CyberStrikeAI figures (agent-banners, identity-grouping).
   - `kibana.alert.rule.name` as the Elastic rule-name field (weak-signals); session field names for Sysmon for Linux, auditd and Elastic Defend (machine-speed).
   - The eland Platinum requirement (anomaly-scoring); the GCP `service-accounts/default/token` path (metadata-credentials).
   - From the ten technique pages added 2026-12-18 (written from SigmaHQ rules; these rest on memory): the 4662 `%%7688`/`%%7684` access codes (dcsync), the PDQ runner path (remote-services), Cobalt Strike's `\\127.0.0.1\ADMIN$\` service path (only a SigmaHQ rule comment), the SysWOW64 WmiPrvSE parent (wmi-execution), the Set-MpPreference aliases (SigmaHQ only), Sysmon logging `REG_EXPAND_SZ` unexpanded (run-keys), event 104's `Channel` field and auditpol writing 4719 (log-tampering).
   - Kusto gaps found: `microsoft_xdr` has no table for System 7045, the Defender log, Security events or `dns_query`, and turns `\CurrentVersion\Run\` into `RegistryKey endswith "...Run*"`, which matches nothing (add to the upstream report).
4. **WASM build in the cloud container:** `wasm-opt` downloads binaryen from github.com release assets and failed here; the unoptimised `pkg/` still works for local checks.
5. **Pending follow-ups:**
   - Use `<Flow>` (title, `mode` push/pull, per-step `etl`) for path diagrams on other pages, such as CI and deploying.
   - Ask the user before adding an ElastAlert target. The Elasticsearch backend has an `elastalert` output.
   - Sort page pipelines by priority in `LiveDetection` and the converter.
   - Report the Kusto backend bugs upstream:
     - `RunMRU*` with a trailing backslash;
     - `sentinel_asim` `OriginalFileName` and "Dvc fields";
     - `Initiated` mapped to `NetworkDirection =~ "true"`;
     - azure_monitor sending Sysmon events to `SecurityEvent`.
   - Build the explorable ideas the writers suggested, where they fit:
     - a GrantedAccess bit explorer;
     - a schedule and look-back gap timeline;
     - a caret obfuscator;
     - a spray shape explorer;
     - an RBA accumulator;
     - a Loki label cardinality explorer.
