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

- **E2E is only for conversion and evaluation** (Pyodide, rsigma WASM) that a unit test cannot reach. The user asked for every other browser check (layout, nav, theme, menus, mobile widths, sidebar) to be removed; don't add new ones. Check visuals with a one-off screenshot instead.
- **E2E in a cloud container:** start a dev server with `bunx vite --port 5199 --strictPort` and set `PLAYWRIGHT_PORT=5199`. Launch Chromium from `/opt/pw-browsers/chromium` with the HTTPS proxy, bypassing localhost.
- **Fast verification:** to check a conversion, run pySigma or sigma-cli locally (pip install the backend versions pinned in `targets.ts`). It takes seconds, where a browser check takes minutes.
- **Network:** many vendor docs hosts are blocked in the cloud container (learn.microsoft.com, docs.splunk.com, elastic.co, developers.cloudflare.com, redcanary.com, thedfirreport.com, cisa.gov, attack.mitre.org). Use the vendors' doc sources on raw.githubusercontent.com instead (MicrosoftDocs/*, elastic/docs-content, cloudflare/cloudflare-docs, splunk/security_content, Azure/Azure-Sentinel, mitre/cti). Say so when a fact rests only on search summaries.

## Docs (`src/docs`)

- **Audience:** detection engineers who want to understand their query languages, quirks, tips and tricks. The docs are not a manual for the app; they use the app's live conversion as a teaching tool.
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
2. **Testing in CI page** (proven, example-led and diagram-led):
   - A diagram of the pull request flow: `sigma check` → convert with pipelines and filters → match test events → artefacts.
   - A full example repo layout.
   - A GitHub Actions workflow that has actually been run.
   - Then replace the CI sections in packs/managing, testing, pipelines/filters, pipelines/index, packs/index and why/ai with one command plus a link.
3. **Deploying page:** one section per target, each with the real converted output and the command that ships it:
   - Splunk `savedsearches.conf`
   - Elastic `siem_rule_ndjson` import
   - Sentinel and Defender custom detections
   - Cloudflare Terraform
4. **Cloudflare automation** (`edge/cloudflare.md`): show a real flow that takes many Sigma rules into Cloudflare custom rules with block, managed_challenge and skip (bypass) actions.
   - Check how pysigma-backend-cloudflare 0.1.0 chooses the action. `rule_action` is a backend option; find out whether there is a per-rule override.
   - Otherwise, convert per action folder or level and merge the Terraform.
   - Show the repo layout and the commands, and verify the output.
5. **Log sources diagrams** (`sources/index.md`): add small diagrams, one per collector or source, showing:
   - push or pull orientation (agent push, API polling, syslog, Logpush, and so on);
   - which ETL stages it performs (extract, transform or field renaming, load, buffering).

   A small Vue component in the style of `IngestLagDiagram.vue` or the explorables fits.
6. **Why Sigma readability page** (`why/index.md`): written with real measured outputs.
   - Splunk is 210, 333 and 438 characters across the three steps; ES|QL is 385, 580 and 765.
   - It is committed as WIP on the session branch only, and its browser check is still pending.
   - Fold it into the shorter style, verify it, then ship it with its home card (also WIP).
7. **Pending follow-ups:**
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
