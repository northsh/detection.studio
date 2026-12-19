# AGENTS.md

Notes for the next agent working on detection.studio. Read this first, then the user's latest message.

## Working with this user

- **An interruption is not a cancellation.** When the user stops you mid-task, they are adding instructions. Keep everything they asked for on the backlog below and finish it, unless they explicitly say to drop something.
- **Write every request down here** (see "Backlog") as soon as it arrives, so nothing is lost between sessions.
- **Do not create pull requests.** Push directly to `main` (it deploys via `.github/workflows/deploy.yml`) and to the session branch you were given. The remote prints "Changes must be made through a pull request"; that is a bypassed warning, not a failure.
- **Commit and push everything to `main`** while the site is in beta (the user's instruction, 2026-12-18), work in progress included, as well as to the session branch.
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
- **Studio docs links:** one Docs link in the sidebar and one in the Studio header (in the ⋮ menu when the header is narrow). The user removed the suggested-pages list (`SidebarDocs`, `relevantDocs`) on 2026-12-19; don't bring it back. Header controls go into the ⋮ menu through `useOverflowItems`, so don't hide them with `hidden md:flex`: a hidden item measures 0px and drops out of both the header and the menu.
- **Base path:** production is served from `/`. Pull request previews on GitHub Pages build with `VITE_BASE=/<repo>/pr-<n>/`. Write public asset URLs and fetches as `${import.meta.env.BASE_URL}...`, never as a hard-coded `/...`. Markdown links and `<img src="/...">` in templates get the base at build time.
- **PR previews:** the `preview` job in `.github/workflows/deploy.yml` pushes each same-repo PR's build to `pr-<n>/` on the `gh-pages` branch and comments the link. `preview-cleanup` deletes it when the PR closes. GitHub Pages must be set to deploy from the `gh-pages` branch (repository Settings, Pages).
- **Theme:** an inline script in `index.html` sets `dark`/`light` before first paint, from the `settings` key in localStorage. Keep it in step with `SettingsStore`.

## Checks

| What | Command |
| --- | --- |
| Everything below but E2E and build | `bun run check` (lint, format check, types, unit tests and prose, in parallel) |
| Types | `bun run typecheck`: `vue-tsc` on `tsconfig.app.json`, then on `tsconfig.test.json` (tests only, with Bun's types), then `tsc` on `tsconfig.node.json` |
| Unit tests | `bun test` (about 2,200 tests, two seconds). Import from `bun:test`. `bun run test:pipelines` runs the PyPI-backed integration suite |
| Lint and format | `bun lint` and `bun fmt` (Bun 1.5 runs oxlint's rules and a prettier-compatible formatter natively; settings in `bunfig.toml`, exclusions in `.prettierignore`) |
| Prose | `bun run lint:prose`: Vale on `src/docs/pages`, then `scripts/lint-ui-prose.ts`, which runs the word-level rules (`.vale/ui.ini`) on Vue component and view strings, `nav.ts` and page titles and descriptions. CI downloads Vale 3.9.1. Errors (dashes, AI vocabulary, What/Why/How headings) fail CI; warnings are annotations |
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
- **Pages:** markdown in `src/docs/pages/**`, routed at `/docs/<path>`. Pages have short sections and one narrative each. Digging deeper is one technique per page (the user's request). Nav (user's order): Prologue, Getting started, Basics (pipelines and filters as separate pages), Methodology (architectural: Pyramid of Pain, scoring, baselines, weak signals, anomaly scoring), Running detections, a "Log sources" section (collection overview, then one hardening page per identity or cloud provider), then a "Digging deeper" section of actionable techniques, one per page, in broad, uneven third-level groups (Execution, Persistence and lateral movement, Credential access, Evasion and impact, Network and cloud, Agent-driven intrusions), then the SIEM guides. Merged-away paths live in `REDIRECTS` in `src/docs/nav.ts`, which `main.ts` turns into redirect routes: add an entry whenever a page is merged or moved. Nav order, groups, accents and icons are in `src/docs/nav.ts`; icon keys are in `src/docs/icons.ts`.
- **Frontmatter:** `icon`, `title` and `description` (no `": "` inside it), plus optional `badges`.
- **Markdown extensions** (`src/docs/markdown.ts`):
  - ` ```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="5-9" ` gives an editable rule converted live. `target@pipeline` picks a built-in pipeline.
  - ` ```json events ` gives test events. Each can carry `"_expect": true|false` and `"_note"`. The bar shows "N/M as expected".
  - ` ```yaml pipeline [target=x] [focus=] ` is a page pipeline. With no target it applies to every target and to the event evaluation. A pipeline with `allowed_backends` is skipped for other targets.
  - ` ```yaml filter [focus=] ` is a Sigma filter file applied to the rule.
  - Live fence flags: `tutorial` (no Open in Studio) and `stacked` (every target's query below the rule).
  - `format="savedsearches"` (every target) or `format="splunk:savedsearches,esql:siem_rule_ndjson"` (per target) converts in that backend output format, live and in Open in Studio.
  - ```` ```diff [file.yml] ```` highlights the file's language and marks changed lines.
  - Callouts: `> [!NOTE|TIP|WARNING|DANGER|TASK] Title` and `> [!FIELD] Source, year` (a sourced field note).
  - Global components can be used in markdown: `Card`, `Cards`, `Steps`, `CodeGroup`, `IngestLagDiagram`, and the explorables `Base64Explorer`, `CidrExplorer`, `CorrelationExplorer`, `CoverageExplorer` and `PyramidExplorer`, plus `TechniqueIndex` (reads `attack:` frontmatter) and `SiemIcons ids=... note=...` (`src/components/docs/explorables`, with logic and tests in `src/lib/explorables`).
  - `<Screenshot src="/images/docs/<page>/<name>.png" alt="..." caption="..." />` shows an image from `public/`. Mock-ups are HTML in `docs-assets/screens/<page>/<name>.html` using `docs-assets/screens/base.css`, rendered with `node scripts/render-screens.cjs [page]`; their caption starts with "Illustration". Keep them generic: no vendor logos, example.com and contoso data, harmless commands. Pass `capture` only for a real screen capture.
  - `## References` lists render through `References.vue` (publisher, domain, a kind filter, six then "Show all"), so give each item exactly one link (a unit test enforces this).
  - A link to a Sigma rule on GitHub (`/blob/.../*.yml`) gets `data-rule`, an Open in Studio icon (`/?rule=<raw url>`) and a hover peek (`RulePeek.vue`). In rule tables, write the repository in its own column: `docs_rule_tables` folds it into a badge.
- **Per-rule settings:** pySigma keeps unknown top-level rule keys as `custom_attributes`; a `template` postprocessing step reads them with Jinja (`rule.custom_attributes.get(...)`, `pipeline.vars`). Postprocessing runs after the output format: in Splunk `savedsearches` it sees the whole stanza, in Elastic `siem_rule*` a dict (templates break it).
- **Cloudflare deploys with Terraform.** The Studio opens the Cloudflare target in the backend's `terraform` format (`DEFAULT_OUTPUT_FORMATS` in `src/types/SIEMs.ts`). Backend 0.2.0 takes each rule's action from a `cloudflare_action` key (default `rule_action`, `log`) and writes one grouped `cloudflare_ruleset`; it has no `skip`, so `/docs/edge/cloudflare` excludes the uptime monitor with a `rules: any` filter. Rules are emitted in input order, so pass `rules/*.yml` for a stable order. Provider 5.30's plan runs a `dry_run=true` API call, so the plan token needs WAF edit rights. `registry.terraform.io` is allowed here, api.cloudflare.com is not, so only `terraform validate` can run in the container.
- **E2E network cache** (`tests/test.ts`) keeps Pyodide and wheels only. It used to cache pypi.org's index too, which hid newly published backend versions.
- **Known limitation:** `LiveDetection` appends page pipelines after built-in ones and ignores `priority`. A page pipeline therefore cannot pre-map fields before a built-in pipeline runs.
- **Studio links to docs examples:** `/?example=<page>&section=<heading-id>` opens a docs live block as a new workspace (rule, page pipelines and filters, test events). The Studio's "Start from a docs example" picker lists them all (`src/lib/docsExamples.ts`, `virtual:docs-examples`).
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
- **Be opinionated.** Present real disagreements fairly, with links, then state the recommended choice.
- **Technique page headings** (the user's wording, 2026-12-19): the broken example sits under "Common rule failures" and the fix under "How to fix it". `Docs.SloganHeadings` allows that one How heading.
- **Second person, familiar** (the user's rule, 2026-12-19). Talk to the reader as "you": "You should measure before you pick a threshold, as baselines drift", "your SIEM", "you'll see". No bare command followed by "because" ("Measure first, because..."); `Docs.ImperativeBecause` flags it. Short "Do this" lists can stay imperative. The "vague you" ban below still applies: a "you" sentence names the system, field or log.
- **No absolutes and no sweeping "no"** (the user's rule, 2026-12-19). Avoid never, always, everything, "all of it", "every single" and similar, and "no X can Y", "no longer", "no one". They read as unnatural. State the real scope or say what happens: "Don't track `master`", "the two disagree", "a rule cannot see it". `Docs.Absolutes` and `Docs.NoClaims` enforce it in pages and component text.
- **No first person** (the user's rule, 2026-12-18). No "I", "I'd", "I'm", "me" or "my" in pages, labels or captions. Write in a passive but opinionated tone: "The better choice is a filter file", "This rule is worth paging on". The `Docs.FirstPerson` Vale rule enforces it.
- **Verify every fact and link.** Never hand-write a query and claim a backend produced it.

### Banned prose patterns (AI-isms)

These patterns make text read as machine-written. Don't use them in pages, diagrams, labels, headings, captions, cards or commit messages. When you find one, rewrite it with the concrete thing it stands for.

**Slogan labels.** Headless clauses used as titles or diagram labels: "What attackers do", "What you log", "What you detect", "Why it matters", "How it works". Write the real noun with a qualifier instead: "Attacker activity (ATT&CK)", "Events in your SIEM", "Events a rule matches".

**Matched sets of three.** Lists or labels built for rhythm, where each item has the same grammar and length ("Write once. Test everywhere. Ship anywhere."). Keep the number of items the content needs, and let them differ in length.

**The vague "you".** Lines that address the reader without saying anything about their systems ("what you care about", "your journey"). Name the system, log, field or team.

**Abstraction instead of detail.** Category words where a specific one exists: "your data" for CloudTrail, "a tool" for `certutil`, "the platform" for Splunk. Every sentence should name something the reader could look up: a product, field, event ID, command, number or file.

**Setup and reveal.** Sentences that promise an insight and then deliver a contrast: "not X but Y", "it's not about X, it's about Y", "the gap between X and Y", "here's the thing", "the real question is". State the claim directly.

**Fragments and slogans.** One- to three-word sentences used for effect ("Simple.", "Hunt first.", "That's it."). Vale's `ShortSentences` rule flags sentences of two words or fewer, but avoid three-word ones written for punch too.

**News-style and editorial headings.** "The broken baseline", "One attack, three rules", "The silent killer". Headings describe the section's content in 2 to 6 plain words: "Approving by process name", "Rules per log source".

**Filler, hedges and intensifiers.** crucial, key, vital, powerful, robust, seamless, leverage, delve, unlock, empower, journey, landscape, ecosystem, very, really, simply, basically, actually, just, of course, truly. Delete the word and keep the sentence.

**AI vocabulary (Vale `Docs.AIVocabulary`, an error in CI).** Words and stock phrases models overuse, Claude above all: lacks, genuine, honestly, straightforward, nuanced, comprehensive, dependable, load-bearing, quietly, "this matters" and "why X matters", "worth noting", notably, arguably, ultimately, serves as, here's the thing, let's dive in, in summary, the one fact, the hard part, earns its place, pays off, for free, in practice, a handful of, leans on, and clichés such as smoking gun. `Docs.Arrows` bans `→` in prose. `Docs.AIPhrasing` warns on habits with honest uses (silently, exactly, lands, sits in, "this is where"). Keep adding tells to `.vale/styles/Docs/AIVocabulary.yml` as you meet them (the user's request). `Docs.SloganHeadings` fails headings, diagram titles and labels that start with What, Why, How, When, Where or Who. `Docs.BoldLeadIns` warns on bullets that open in bold.

**Punctuation tells.** No em or en dashes, no semicolons, and no colon-led reveals in running prose ("The answer: filters."). Use full stops, commas and plain sentences.

**Decorative structure.** An icon on every line, coloured chips, pill badges, tinted rows, glows, or bold lead-ins on every bullet. Keep colour, icons and bold for what is wrong or needs action.

**The test.** Before keeping a sentence, ask two things. Could it appear unchanged on any other product's website? Would a senior detection engineer skip it? If either answer is yes, rewrite it with a specific fact or delete it.

## Backlog (requests not done yet)

Keep this list current. Remove items only when they are shipped.

0. **Voice-memo review follow-ups (2026-12-18).** Shipped: coverage diagram, technique index with ATT&CK IDs, stacked and tutorial live blocks, events bar icons, the unfinished notice, callout colours, diff YAML, the ES|QL pipe, vendor language labels, and the AWS-based Getting started page. Still open: the CardinalOps "12% of rules never fire" figure (search summaries only, not published), and checking the new pages on mobile.
0a. **Voice memos 3 to 5 (2026-12-18), still open.** Shipped: pipelines, filters, log sources and Pyramid of Pain rewrites; Scoring rules merged into the Pyramid; baselines rework; Flow without monospace, with icons; mobile Studio arrow; unfinished ping; acronym test; Vale bans semicolons and two-word sentences.
   - System diagrams on pages other than Log sources (CI, Cloudflare): use `<Flow>` `group` for steps on one system and `branches` for separate destinations.
   - Cards out to the Sigma docs where pages explain Sigma itself. More casual, natural English site-wide.
   - `LiveDetection` option to open on a given tab (the filters page wants the filter tab first).
   - Sources page facts from memory: RFC 3164 time zones, the S3 CLI lifecycle JSON and `GLACIER_IR`, rsyslog `StreamDriverAuthMode` values.
   - An ASD or NIST detection-governance citation for Scoring rules (cyber.gov.au was blocked).
   - fixlinks flags `/docs/pipelines/filters#checking-filter-ids` because the id sits on a `<details>` element. The anchor works in the browser.
0d. **Sweep the docs and components for the banned prose patterns** (2026-12-18). CI now checks the word-level patterns everywhere, components included. Still manual: matched sets of three, the vague "you", abstraction instead of detail, and the 73 `Docs.AIPhrasing` and 27 `Docs.BoldLeadIns` warnings.
0o. **Docs speed and docs-site features (2026-12-19).** Shipped: the docs entry chunk went from 367 KB to 182 KB gzipped (Sentry Replay and Feedback load when idle in `src/lib/sentryLazy.ts`, the Studio shell is async in `StudioShell.vue`); links prefetch their page chunk on hover, focus or touch and the next page when idle (`src/lib/prefetch.ts`); a loading bar for slow navigations; "Copy page" with View as Markdown, Open in Claude or ChatGPT and Edit on GitHub (`PageActions.vue`); `/docs/<path>.md`, `llms.txt` and `llms-full.txt` (`docsMarkdownPlugin.ts`); heading links that copy the section URL and click-to-zoom images; "Was this page helpful?" through Sentry feedback; per-page title, description, canonical and social tags (`useDocsHead.ts`, applied in `ssgOptions.onPageRendered`, because vite-ssg renders with unhead v2 and the app uses v3); `sitemap.xml` and `robots.txt`; a 1200x630 social image per page (`docsOgPlugin.ts`, satori and resvg); "Updated" dates from git (`docsGitPlugin.ts`, so the deploy checkout uses `fetch-depth: 0`); `/docs/changelog`; keyboard shortcuts (`/`, `[`, `]`, `j`, `k`, `g h`, `?`). Still open: about 51 KB of every page's table of contents sits in the entry (frontmatter module) and could move into each page chunk; never `import("@sentry/vue")` dynamically, as it keeps every export.
0q. **Split the Prologue from an Introduction (2026-12-19).** Shipped: `/docs` is the 2027 context (agents on the attacking side, model-written queries, log volume, the Pyramid, the docs' opinions) and `/docs/introduction` (first in Getting started) holds the live five-language rule, sigma-cli setup, the ADS note, a reading order, the section map, `TechniqueIndex` and the language quirks table. Still open: check both on mobile.
0p. **Bun 1.5 and a simpler build chain (2026-12-19).** Shipped: `bun test`, `bun lint`, `bun fmt` and `Bun.build` replace vitest, oxlint, oxlint-tsgolint, oxfmt and tsup; CI pins Bun from `packageManager`; one reformat commit, listed in `.git-blame-ignore-revs`. Notes: `bun check` cannot read `.vue` files (it needs a TypeScript 7.1 content mapper that `@vue/language-core` does not ship), so `vue-tsc` and TypeScript 6 stay. Bun honours `// @vitest-environment jsdom` (pipelineAutocomplete needs it). An `it.each` row that is an empty array passes no arguments, so the callback's parameter becomes the done callback and times out: wrap rows in arrays. `bun fmt` needed two passes on `renamePipeline.ts`. pysigma-node dropped its `dev` watch script. Still open: the pipeline integration test "every generic example converts on cloudflare" fails (it failed under vitest too).
0k. **Diagrams, methodology and an Advanced section (2026-12-19).** Shipped: `<Flow>` redesign (icon tiles in `FlowNode.vue`, system bands, a rail on phones and wherever the left-to-right layout would not fit, fan-outs side by side or as a tree; width estimates in `flow.ts`), Methodology cut to four pages (`method/start` "Detection engineering in 2027", Pyramid and baselines, coverage, `method/scoring` for scoring, routing, weak signals and anomalies), and an Advanced section (Volt Typhoon, Midnight Blizzard, delegation abuse, SCCM abuse, ESXi ransomware), each page with a lab plan for the future Labs project. The "Let's Move it!" article (jankopecky.net, now allowed in this environment) became `advanced/ntsvcs-lateral-movement` under a "Red team research" group.
0l. **Start page, rule peeks and a quality pass (2026-12-19).** Shipped: the start page leads with log health (coverage, correctness, lag, each tracked with a recovery playbook), then automation; GitHub Sigma rule links get an Open in Studio icon (`/?rule=<raw url>`, `src/lib/githubRule.ts`) and a hover peek of the rule (`RulePeek.vue`); a usefulness pass over every section. Still open, as the pass ran out of time on these: deeper/com-hijacking, scheduled-tasks, bits-jobs, wmi-subscriptions, remote-services, rdp-tunnelling, accessibility-features, edr-silencing, defender-tampering, byovd, shadow-copies, dns-tunnelling, identity-grouping, cloudtrail-stopped, kubernetes-exec, ntds, honeytokens, ldap-recon, adcs-abuse, shadow-credentials, coercion, 12 of the 15 Network and cloud and Agent-driven pages (mfa-fatigue, hallucinations and iam-persistence were done), and the defender, sentinel, crowdstrike, secops, sentinelone and datalake guides.
0m. **Coverage and testing opinions (2026-12-19).** Shipped on `method/coverage` and `method/start`: don't show auditors an ATT&CK coverage dashboard, as they read 100% as the goal; ATT&CK shows the unmapped parts of the business, so mapped coverage gives false confidence; report log coverage, efficacy tests, false positive rates, MTTR (respond) and MTTR (resolve); automated Atomic Red Team as the closed loop; split the matrix by log source and scoped matrices, with a model proposing techniques to disable (Office macros on Linux servers).
0n. **Components over repeated markdown (2026-12-19).** Shipped: the repository is a badge on the rule link in "Sigma rules on GitHub" tables; `## References` renders through `References.vue` (publisher, domain, a kind filter, the first six then "Show all"); tables wrap to the column on desktop and scroll only below 768px; Flow diagrams pick the rail when a row would not fit. Still open: the "Do this" TIP checklists on 94 pages could become a component.
0j. **Sidebar and log sources (2026-12-19).** Shipped: a "Hardening guides" section with guide cards and extra settings on each source page; `DocsNav.vue` (one nav for sidebar and sheet) colours each group's tile and active link with its accent; Log sources is its own nav section (Collecting logs, Identity providers, Cloud and code); groups marked `collapsible` in `nav.ts` (Digging deeper, SIEM guides) fold unless they hold the current page, cutting the nav from about 4,200px to 1,300px. Still open: the hardening guide URLs seen only in search results (see `UNVERIFIED.md`).
0i. **Screenshots and more source pages (2026-12-19).** Shipped: 14 illustrations on 11 technique pages (ClickFix, device code phishing, MFA fatigue, OAuth consent, ISO and LNK, DLL sideloading, COM hijacking, Run keys, inbox rules, log tampering, EDR silencing), and source and hardening pages for Entra ID, Google Workspace, GitHub and AWS. Still open: their claims in `UNVERIFIED.md`, more illustrations where a screen helps (shadow copies, AD CS templates, Golden SAML), and Kusto 1.0.1 quoting dotted Entra fields (`properties.message`) as string literals, so those rules match nothing (report upstream).
0h. **Research round (2026-12-19), 20 to 30 agents.** Improve every page with researched tips and more reference cards to blog posts. Add a "Sigma rules on GitHub" table to every technique page (rules from SigmaHQ and other public repos, read and checked). New pages: Okta log sources and hardening first (ASD/ACSC and vendor hardening guides), then NTP hijacking and other recent techniques. Shipped 2026-12-19: 12 new pages (Okta log sources and hardening; ClickFix, DLL sideloading, COM hijacking, AD CS abuse, shadow credentials, coercion, NTP hijacking, EDR silencing, device code phishing, inbox rules, Golden SAML), tips, about 320 reference cards and 390 Sigma rule rows. Still open: the claims listed in `UNVERIFIED.md` (vendor hosts were blocked) and the Kusto `microsoft_xdr` registry value-name bug (`\DllName`, `\InprocServer32\(Default)` end up in `RegistryKey`). The local rule corpus lives in the scratchpad (`corpus/`), cloned from SigmaHQ/sigma, mdecrevoisier/SIGMA-detection-rules, joesecurity/sigma-rules, mbabinski/Sigma-Rules, tsale/Sigma_rules, okta/customer-detections, dcrowder252/threat-hunting-detections and P4T12ICK/Sigma-Rule-Repository.
0g. **Visual review (2026-12-18), especially on mobile.** Shipped: test events gap, output background (the editor's active-line highlight), coverage diagram with a tall phone layout, tables in a scroll wrapper with edge shadows, code language header, output fade, Base64/ingest lag/code group at 390px, plain badges and card tags, details styling, no mailto on example emails. Still open:
   - Live block file tabs and the rule pane clip with no overflow cue.
   - TechniqueIndex entries without ATT&CK IDs (agent-banners, hallucinations, honeytokens, identity-grouping).
   - Methodology cards have no reading time. The target selector is a label on some blocks and a dropdown on others.
   - Callout title weight and list spacing differ between callout types.
0f. **"Do better overall" pass (2026-12-18):**
   - Shipped: prose rewrite of every page, 25 new technique pages, reworked SIEM guides plus CrowdStrike, Google SecOps, SentinelOne and data lake guides, SQLite and Loki as hunting guides, `method/coverage`, and Studio integration (example picker, `/?example=` links, events and source page carried into the Studio).
   - Round 1 of the review loop (core path, technique pages, SIEM guides, Studio) is applied. Still open: a second review round.
   - Run `node scripts/docs-check.cjs` on the four new SIEM guides (their live blocks were checked with sigma-cli only), and check that a page pipeline's `vars:` reaches the built-in Athena pipeline.
1. **Less prose on the unmerged pages.** The merge cut the docs from about 75,000 to 45,000 words. Still to trim in the same style (a "Do this" block, then the example, then only what is needed): edge/cloudflare (splunk/tuning, elastic/tuning, packs/managing, spraying, egress, loki and sqlite were trimmed 2026-12-19).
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
   - Silent hosts and time tampering (2026-12-18): the four hand-written silence queries and the three lag queries were never run; Windows Firewall `Direction` 2 as outbound; the SCCM path `C:\Windows\CCM\CcmExec.exe`; 4616's `PreviousTime`/`NewTime`; whether the rollback's own 4616 carries the false time; `net time /set` syntax; Sentinel `SecurityEvent.TimeGenerated` as host time. SigmaHQ now tags firewall tampering with newer ATT&CK IDs (T1686.003, T1685); the pages keep T1562.004/.006 and T1070.006.
   - Kusto gaps found: `microsoft_xdr` has no table for System 7045, the Defender log, Security events or `dns_query`, and turns `\CurrentVersion\Run\` into `RegistryKey endswith "...Run*"`, which matches nothing (add to the upstream report).
   - New SIEM guides (2026-12-18), resting on memory: UDM search operator precedence (decides whether the SecOps windash chain is a bug), PowerQuery `(?i)` support, S1QL backslash escaping, OCSF field names in Security Lake, SentinelOne's move to its data lake.
   - New technique pages (2026-12-18), resting on memory: `TargetOutboundUserName` (pass-the-hash), CloudTrail and Entra `modifiedProperties` field shapes, Okta push semantics (mfa-fatigue), ASR rule names, `\mojo.` pipe names, the OneDrive task name, BITS event fields, the CurVer UAC variant, Debian crontab temp files, the node_exporter command, Tetragon keys and `lokitool` (Loki), and "since ATT&CK v18" (coverage).
4. **WASM build in the cloud container:** `wasm-opt` downloads binaryen from github.com release assets and failed here; the unoptimised `pkg/` still works for local checks.
5. **Pending follow-ups:**
   - Use `<Flow>` (title, `mode` push/pull, per-step `etl`, `group` for one system, `branches` for fan-out) for path diagrams on other pages, such as CI and deploying.
   - Ask the user before adding an ElastAlert target. The Elasticsearch backend has an `elastalert` output.
   - Sort page pipelines by priority in `LiveDetection` and the converter.
   - Report the Kusto backend bugs upstream:
     - `RunMRU*` with a trailing backslash;
     - `sentinel_asim` `OriginalFileName` and "Dvc fields";
     - `Initiated` mapped to `NetworkDirection =~ "true"`;
     - azure_monitor sending Sysmon events to `SecurityEvent`;
     - `microsoft_xdr` keeping `\Debugger` in `RegistryKey` and rejecting `CurrentDirectory`; Kusto refusing `fieldref`.
   - Report upstream: the Kusto `microsoft_xdr` pipeline has no mapping for `SourceFilename` (`file_rename` should map it to `PreviousFileName` and add `ActionType == "FileRenamed"`).
   - Report upstream: Loki 0.17.0 `-f ruler` and `grafana_alerting` write correlation rules as Python dict text. Splunk raises "ORing FieldRef matching is not yet supported".
   - Build the explorable ideas the writers suggested, where they fit:
     - a GrantedAccess bit explorer;
     - a schedule and look-back gap timeline;
     - a caret obfuscator;
     - a spray shape explorer;
     - an RBA accumulator;
     - a Loki label cardinality explorer.
