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
- **Evaluator:** rsigma WASM (`rsigma-wasm/`).
  - It does not evaluate correlation thresholds.
  - It ignores `scope` and `rule_attribute`; the docs work around this with a `resolveRuleAttributes` shim.
- **SIEM picker:** `src/components/SIEMSelector.vue`. It groups Splunk, Elasticsearch and Grafana; every other vendor goes in the "other" list.
- **Studio sidebar docs:** `src/components/SidebarDocs.vue` plus `src/lib/relevantDocs.ts`. It suggests pages from the selected target, the rule's content, and the pipelines and filters in the workspace. Only pages listed in `src/docs/nav.ts` are suggested.
- **Base path:** production is served from `/`. Pull request previews on GitHub Pages build with `VITE_BASE=/<repo>/pr-<n>/`. Write public asset URLs and fetches as `${import.meta.env.BASE_URL}...`, never as a hard-coded `/...`. Markdown links and `<img src="/...">` in templates get the base at build time.
- **PR previews:** `deploy.yml` builds a `preview-pr-<n>` artifact for each pull request (base `/<repo>/pr-<n>/`, kept 30 days). `previews.yml` runs after each Build & Deploy run (`workflow_run`, so from `main`), downloads the latest preview of every open same-repo pull request, adds an index page, and deploys them together with `actions/deploy-pages`; a closed pull request drops out on the next run. Repository Settings, Pages, Source must be "GitHub Actions". A change to `previews.yml` only takes effect once it is on `main`.
- **Theme:** an inline script in `index.html` sets `dark`/`light` before first paint, from the `settings` key in localStorage. Keep it in step with `SettingsStore`.

## Checks

| What | Command |
| --- | --- |
| Types | `bun run typecheck` |
| Unit tests | `bunx vitest run` (about 1,700 tests, a few seconds) |
| Prose | `vale src/docs/pages`. CI downloads Vale 3.9.1. Errors (dashes, filler words) fail CI; warnings are annotations |
| E2E | `bunx playwright test tests/<file> --trace off --reporter=line` |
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
- **Pages:** markdown in `src/docs/pages/**`, routed at `/docs/<path>`. Nav order, groups, accents and icons are in `src/docs/nav.ts`; icon keys are in `src/docs/icons.ts`.
- **Frontmatter:** `icon`, `title` and `description` (no `": "` inside it), plus optional `badges`.
- **Markdown extensions** (`src/docs/markdown.ts`):
  - ` ```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="5-9" ` gives an editable rule converted live. `target@pipeline` picks a built-in pipeline.
  - ` ```json events ` gives test events. Each can carry `"_expect": true|false` and `"_note"`. The bar shows "N/M as expected".
  - ` ```yaml pipeline [target=x] [focus=] ` is a page pipeline. With no target it applies to every target and to the event evaluation. A pipeline with `allowed_backends` is skipped for other targets.
  - ` ```yaml filter [focus=] ` is a Sigma filter file applied to the rule.
  - Callouts: `> [!NOTE|TIP|WARNING|DANGER] Title` and `> [!FIELD] Source, year` (a sourced field note).
  - Global components can be used in markdown: `Card`, `Cards`, `Steps`, `CodeGroup`, `IngestLagDiagram`, and the explorables `Base64Explorer`, `CidrExplorer`, `CorrelationExplorer` and `PyramidExplorer` (`src/components/docs/explorables`, with logic and tests in `src/lib/explorables`).
  - `## References` lists become link cards, so give each item exactly one link (a unit test enforces this).
- **Known limitation:** `LiveDetection` appends page pipelines after built-in ones and ignores `priority`. A page pipeline therefore cannot pre-map fields before a built-in pipeline runs.
- **Tests that pin docs behaviour:** `tests/docs.spec.ts` checks live blocks on the home page, filters, pipelines/scope and pipelines/index. Read it before changing a live block it covers.

### Writing style (the user's rules)

- **Cross-link.** Link a topic at its first mention on a page when another page covers it.
- **Respect the reader's time, always.** Say each thing once, on one page, and link to it everywhere else. Cut any sentence a senior engineer would skip.

- **Write for people using the docs, not a textbook.** Less prose overall. Lead with the example, the command or the diagram. Use tables and short lists where a paragraph would only enumerate.
- **Show it done instead of saying it can be done.** For example, the Cloudflare page should show a real automation that takes a folder of Sigma rules into Cloudflare with block, challenge and skip actions.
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

1. **Less prose, more designed for use.** The docs hold about 60,000 words of prose. Cut the generic pages (method, packs, testing, pipelines, deeper, why) by about half:
   - Open each page with a short "Do this" block: the answer, the command and the rule.
   - Follow with the live example, then only the explanation needed to apply it.
   - Keep one or two field notes per page, only those that change what you would do.
   - Lightly trim the SIEM pages.
2. **Deploying page:** one section per target, each with the real converted output and the command that ships it:
   - Splunk `savedsearches.conf`
   - Elastic `siem_rule_ndjson` import
   - Sentinel and Defender custom detections
   - Cloudflare Terraform
3. **Why Sigma readability page** (`why/index.md`): written with real measured outputs.
   - Splunk is 210, 333 and 438 characters across the three steps; ES|QL is 385, 580 and 765.
   - It is committed as WIP on the session branch only, and its browser check is still pending.
   - Fold it into the shorter style, verify it, then ship it with its home card (also WIP).
4. **"Digging deeper" nav group (eleven pages) and GitHub Pages PR previews:** in review as a pull request from `claude/wizardly-archimedes-wav16r`. Remove this item once it merges. Facts on those pages that rest only on search summaries (vendor hosts were blocked), to verify from the originals:
   - Sysdig "AI agent at the wheel" (May 2026): marimo CVE-2026-39987, eight SSH sessions, 12 calls across 11 IPs in 22 seconds, the langflow-style schema (machine-speed, lineage, identity-grouping, hallucinations, weak-signals).
   - Elastic Security Labs "36 hours, no isolation" and the CyberStrikeAI figures (agent-banners, identity-grouping).
   - `kibana.alert.rule.name` as the Elastic rule-name field (weak-signals); session field names for Sysmon for Linux, auditd and Elastic Defend (machine-speed).
   - The eland Platinum requirement (anomaly-scoring); the GCP `service-accounts/default/token` path (metadata-credentials).
   - Later batch for the same group: Kerberoasting, DCSync, LSASS access masks, DNS tunnelling, log tampering.
5. **WASM build in the cloud container:** `wasm-opt` downloads binaryen from github.com release assets and failed here; the unoptimised `pkg/` still works for local checks.
6. **Pending follow-ups:**
   - Re-check the third live block on deeper/obfuscation, which showed "-" once.
   - Use `<Flow>` (title, `mode` push/pull, per-step `etl`) for path diagrams on other pages, such as CI and deploying.
   - Ask the user before upgrading pysigma-backend-elasticsearch to 2.3.0. It lowercases fields in ES|QL output, so pages that teach ES|QL case sensitivity must change with it.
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
