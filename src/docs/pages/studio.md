---
icon: start
title: Using Detection Studio
description: The Studio editor, workspaces, conversion targets, sample data, sharing, exports and what leaves your browser.
---

The Studio at [detection.studio](/) is where every live block in these docs comes from. It converts Sigma rules with the same pySigma backends you'd run in CI, and evaluates them against sample events in your browser. Other pages link here for the buttons.

<Screenshot capture src="/images/docs/studio/overview.png" alt="The Studio with a workspace holding a filters folder with docs_filter.yml and a rules folder with the domain admin enumeration rule, the rule in the editor, the Splunk query below it with the filter's NOT clause, and a sample data summary of 3 records, 2 matches and 3/3 as expected" caption="The filtering page's first example opened in the Studio. The filter file sits beside the rule, the Splunk query carries its NOT clause, and the sample data panel compares the matches with the page's expected results." />

## Editor and files

The editor completes Sigma keys as you type: top-level fields, `logsource` categories, products and services, modifiers, condition patterns, levels, statuses, ATT&CK tactics and Windows event IDs. It completes correlation and pipeline keys too, and reports schema errors in pipeline files.

A workspace holds four kinds of file, added from the file list.

| File | Use |
| --- | --- |
| Sigma rule | One detection. The menu offers process, network, registry and file templates |
| Sigma correlation rule | Event count, value count or temporal (ordered temporal is not offered yet) |
| Sigma filter | Exclusions applied to rules at conversion, covered in [Filtering false positives](/docs/filtering) |
| Sigma pipeline | Field mappings and transformations, covered in [Field mapping and normalisation](/docs/data-quality/field-mapping) |

The Settings page holds a default author, a default SIEM and the theme.

## Workspaces

A workspace is a named set of files, a selected target, pipelines, output format and backend options, plus one sample data set. Create, rename and delete workspaces from the sidebar, and duplicate files within one.

In Chrome and Edge, "Open a folder" in the workspace menu works on a rule repository in place. The files stay on your disk, edits are written back when you save, and a file that changed on disk in the meantime is asked about first. Filters in the folder apply from the start, and pipelines once you turn them on.

## Problems in rules and folders

The bar under the editor counts the errors and warnings in every file of the workspace. In a folder workspace it covers the whole folder, with your unsaved edits. Open it and click a problem to go to its line.

An error is something pySigma refuses, such as `|contains: 443` without quotes or a CIDR with host bits set. A warning converts and is probably a mistake:

- a selection missing from the condition
- an id or name that two files share
- a filter whose log source doesn't cover the rule it names

Export writes the list as JSON, or as SARIF for GitHub code scanning. To stop a pull request on the same mistakes, run `sigma check` as in [Automated testing](/docs/detection-as-code/testing).

## Targets and output formats

The target picker in the header lists every backend in `packages/pysigma-node/src/targets.ts`, from Splunk, ES|QL, Lucene, EQL and Loki to Kusto, SecOps, CrowdStrike LogScale, SentinelOne, the SQL engines and Cloudflare WAF. Each target pins its backend version and its own pySigma stack, so the query matches what that backend release produces.

Beside the query, the output format menu switches between the backend's formats, such as Splunk `savedsearches` or Elastic `siem_rule_ndjson`. Cloudflare opens in its `terraform` format, which [Cloudflare WAF](/docs/edge/cloudflare#deploy-with-terraform) deploys. Backend options are passed to the backend as written, and an empty field keeps the default.

The pipeline picker adds the backend's built-in pipelines, such as `microsoft_xdr` for Kusto. Pipeline and filter files in the workspace apply as well.

## Sample data and evaluation

Load events into the sample data panel to see which ones a rule matches. The panel takes JSON, NDJSON, JSONL and CSV, and detects the format from the content. Files with a UTF-16 byte order mark, which Windows PowerShell 5 writes with `Out-File`, are decoded correctly. EVTX files are refused with a message: convert them to JSON first with a tool such as EvtxECmd.

Evaluation runs in the browser on rsigma, compiled to WebAssembly, and shows records, matches and the match rate. A regex box filters the raw lines. Check two limits before you trust a result.

- rsigma supports fewer pipeline features than pySigma. Pipelines it can't run are listed under "Pipelines not supported for sample data". They still apply to the converted query.
- A correlation rule counts events in a sliding window and reads their time from `@timestamp`, `timestamp`, `EventTime`, `TimeCreated` or `eventTime`. Splunk and ES|QL count in fixed buckets, so a burst that alerts here can split across two of theirs.

When a rule carries a SigmaHQ `regression_tests_path`, the Studio fetches that rule's regression events from the SigmaHQ repository and compares the match count with the expected one.

## Field actions

Click a field in the converted query to open its menu.

<Screenshot capture src="/images/docs/studio/field-actions.png" alt="The field menu open on User in the Splunk query, offering Exclude a value, Rename field, Remove from query and Copy field name" caption="The menu for User in the Splunk query from the example above." />

| Action | Result |
| --- | --- |
| Exclude a value | Writes the value to the workspace's `exclusions` filter file. Values seen in the sample data are offered first |
| Rename field | Adds or edits a pipeline step that renames the field for rules with this log source |
| Remove from query | Adds a pipeline step that drops the field. Delete that pipeline to bring it back |
| Copy field name | Copies the name as the backend wrote it |

Each action edits a file you can read and commit.

## Docs examples

Every live block in these docs has an "Open in Studio" link. It opens the rule, the page's pipelines and filters, and its test events in a new workspace. When the events carry `_expect`, the sample data panel shows "Expected results from the docs page" and names each missed event or false positive.

The same examples are searchable from "New from a docs example" in the workspace menu, by technique, ATT&CK ID or field. Links work from outside the docs too:

- `/?example=deeper/dcsync` opens the first example on that page.
- `/?example=deeper/dcsync&section=<heading-id>` opens the first example under that heading.
- `/?rule=<GitHub URL>` opens a Sigma rule file from GitHub in a new workspace.

The rules browser at [/browser](/browser) lists SigmaHQ rules and fetches each rule file from jsDelivr.

## Sharing

Share copies a link that carries the workspace in the URL fragment: its files, open tabs, target, pipelines, output format and backend options. It leaves out sample data and evaluation results. The fragment is compressed JSON and is not sent to the server when the link is opened, but anyone holding the link can decode it, so treat it like the rules themselves. A shared workspace opens alongside the recipient's own, named with "(Imported)". Paste a link into "Import" to open it without following it.

## Exports

| Export entry | Result |
| --- | --- |
| Workspace files | A ZIP laid out for sigma-cli, with `rules/` (correlation rules included, so `sigma convert ./rules` finds them), `pipelines/`, `filters/` and a README naming the backend for the selected target |
| Convert all rules | Every rule converted with the current target, output format and options. Copy the result, download it as one file, or download a ZIP with one query per rule |

To run the export in CI, follow [Automated testing](/docs/detection-as-code/testing).

## Working offline

The Studio keeps itself in the browser after the first visit, about 26 MB with one target. Opened again without a connection, from a tab or as an installed app, it edits, converts and tests rules as before.

- A target works offline once you have used it. **Download the other targets** under [Settings](/settings), Offline use, stores the rest, a few megabytes more.
- With a connection you get the current version of the site. The stored one is for when the network fails or takes over 4 seconds.
- The rest of the site needs a connection: this handbook, the rule browser, Labs, and rules opened from GitHub.
- Clearing the browser's site data removes the stored copy along with your workspaces. To remove only the copy, untick **Keep the Studio on this computer** in the same place.

## Privacy and network calls

Conversion and evaluation run on your machine. Workspaces, files, sample data and settings are stored in the browser's local storage and are not uploaded. The Studio does make these network requests:

| Request | Host | Sends |
| --- | --- | --- |
| Pyodide runtime | cdn.jsdelivr.net | Nothing of yours |
| Backend packages for the selected target | pypi.org, files.pythonhosted.org | Package names and versions |
| SigmaHQ rules and regression events | cdn.jsdelivr.net | The rule path requested |
| A rule opened with `?rule=` | raw.githubusercontent.com | The rule's URL |
| Error and performance monitoring | Sentry | See below |

The production build reports errors and page performance to Sentry. It records a session replay for 10% of sessions and for every session with an error, with text masking turned off, so a replay can contain rule text and sample events shown on screen. Docs page votes go to Sentry too. Monitoring is disabled in automated browsers. If your rules or events are sensitive, keep them out of the hosted Studio and convert them with sigma-cli locally, as [Automated testing](/docs/detection-as-code/testing) does in CI.
