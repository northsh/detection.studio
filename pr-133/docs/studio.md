# Using Detection Studio

> The Studio editor, workspaces, conversion targets, sample data, sharing, exports and what leaves your browser.

Source: https://detection.studio/docs/studio

The Studio at [detection.studio](https://detection.studio/) converts Sigma rules with the same pySigma backends you'd run in CI, and evaluates them against sample events in your browser. Every live block in these docs comes from it. Other pages link here for the buttons.

<Screenshot capture src="https://detection.studio/images/docs/studio/overview.png" alt="The Studio with a workspace holding a filters folder with docs_filter.yml and a rules folder with the domain admin enumeration rule, the rule in the editor, the Splunk query below it with the filter's NOT clause, a sample data summary of 3 events, 2 matched and 3/3 as expected, and the Inspector on the right with field use and similar SigmaHQ rules" caption="The filtering page's first example opened in the Studio. The filter file sits beside the rule, the Splunk query carries its NOT clause, and the sample data pane compares the matches with the page's expected results. The Inspector sets the rule beside SigmaHQ's." />

## Editor and files

The editor completes Sigma keys as you type: top-level fields, `logsource` categories, products and services, modifiers, condition patterns, levels, statuses, ATT&CK tactics and Windows event IDs. It completes correlation and pipeline keys too, and reports schema errors in pipeline files.

A workspace holds four kinds of file, added from the file list.

| File | Use |
| --- | --- |
| Sigma rule | One detection. The menu offers process, network, registry and file templates |
| Sigma correlation rule | Event count, value count or temporal (ordered temporal is not offered yet) |
| Sigma filter | Exclusions applied to rules at conversion, covered in [Filtering false positives](https://detection.studio/docs/filtering) |
| Sigma pipeline | Field mappings and transformations, covered in [Field mapping and normalisation](https://detection.studio/docs/data-quality/field-mapping) |

The Settings page holds a default author, a default SIEM and the theme.

## Panes and menus

Drag the gap between two panes to resize them, and double-click a title bar to fill the window with that pane. Each pane has its own colour, and the layout is remembered. **View, Reset the layout** brings back the first one.

| Pane | Holds |
| --- | --- |
| Files | The workspace's rules, filters and pipelines |
| Editor | The open files, a tab each |
| Output | The converted query, a comparison of targets, or every target |
| Sample data | Events, and which of them the rule matches |
| Problems | Errors and warnings in every file |
| Inspector | The active rule beside SigmaHQ, Labs and this handbook |

The menu bar and the search box (Ctrl K, or ⌘K) run the same commands and show their shortcuts. The status bar at the bottom counts problems and matched events, and names the converter and its version.

## Workspaces

A workspace is a named set of files, a selected target, pipelines, output format and backend options, plus one sample data set. Create, rename and delete workspaces from the sidebar, and duplicate files within one.

In Chrome and Edge, "Open a folder" in the workspace menu works on a rule repository in place. The files stay on your disk, edits are written back when you save, and a file that changed on disk in the meantime is asked about first. Filters in the folder apply from the start, and pipelines once you turn them on.

## File history

The Studio keeps earlier versions of your files as you edit, in a workspace or a folder. Open them with the clock button in the editor's title bar, or with **File, History of the file**.

- **Since this version** shows what you would undo by restoring it. **In this version** shows only its own change.
- **Restore** puts the text back in the editor, and the text it replaces becomes a version too.
- **Name** marks one worth finding again, such as the rule before a tuning session. Named versions are kept for good.

**File, Deleted files** lists what was deleted from the workspace, and restores a file with its history.

Two minutes of typing count as one version, and a large deletion starts a new one. After a day the Studio keeps one version an hour, after a week one a day, and it drops unnamed versions after 90 days. The versions stay in this browser and are not part of a share link. Git remains the place for a team's history. [Settings](https://detection.studio/settings) has a switch and a button that deletes them all.

## Problems in rules and folders

The status bar counts the errors and warnings in every file of the workspace. In a folder workspace it covers the whole folder, with your unsaved edits. Click the count to open the Problems pane, and a problem to go to its line.

An error is something pySigma refuses, such as `|contains: 443` without quotes or a CIDR with host bits set. A warning converts and is probably a mistake:

- a selection missing from the condition
- an id or name that two files share
- a filter whose log source doesn't cover the rule it names

Export writes the list as JSON, or as SARIF for GitHub code scanning. To stop a pull request on the same mistakes, run `sigma check` as in [Automated testing](https://detection.studio/docs/detection-as-code/testing).

## Targets and output formats

The target picker in the header lists every backend in `packages/pysigma-node/src/targets.ts`, from Splunk, ES|QL, Lucene, EQL and Loki to Kusto, SecOps, CrowdStrike LogScale, SentinelOne, the SQL engines and Cloudflare WAF. Each target pins its backend version and its own pySigma stack, so the query matches what that backend release produces.

Beside the query, the output format menu switches between the backend's formats, such as Splunk `savedsearches` or Elastic `siem_rule_ndjson`. Cloudflare opens in its `terraform` format, which [Cloudflare WAF](https://detection.studio/docs/edge/cloudflare#deploy-with-terraform) deploys. Backend options are passed to the backend as written, and an empty field keeps the default.

The pipeline picker adds the backend's built-in pipelines, such as `microsoft_xdr` for Kusto. Pipeline and filter files in the workspace apply as well.

## Comparing targets

**Compare** in the Output pane puts two or more targets side by side. Each column has its own built-in pipelines, and the pin makes its target the Studio's. **Every target** converts the rule for all of them and lists the ones that refuse it, with the backend's reason.

A converted query says nothing about whether the fields exist in your logs. Check the pipeline as in [Field mapping and normalisation](https://detection.studio/docs/data-quality/field-mapping). A refusal concerns the backend, such as a modifier it can't write.

## Inspector

After each edit, the Inspector sets the active rule beside SigmaHQ's, runs it on recorded attacks and links the handbook pages for its techniques.

| Section | Shows |
| --- | --- |
| Rule | Severity and status, which you can change here, plus log source, techniques and ID |
| Fields | The share of SigmaHQ rules for the same log source that read each field. A likely typo gets a button with the usual name |
| Attack recordings | The rule run on the events [Labs](https://detection.studio/labs) recorded for its ATT&CK techniques. A recording's events load into the sample data pane |
| SigmaHQ rules like it | Published rules that look for the same values |
| Handbook | The pages here about its techniques |

A rule that finds something new can show no match in the recordings, which hold only events that a published rule matched. Before you drop it, test it on events from your own systems.

## Sample data and evaluation

Load events into the sample data panel to see which ones a rule matches. It takes EVTX, JSON, NDJSON, JSONL and CSV, and detects the format from the content. Files with a UTF-16 byte order mark, which Windows PowerShell 5 writes with `Out-File`, are decoded correctly.

Fields under `Event.System` and `Event.EventData` in a Windows event log move to the top level, where Sigma rules read them. JSON written by `evtx_dump` is flattened the same way. A `4688` event keeps `NewProcessName`, so a rule that reads `Image` needs a [pipeline](https://detection.studio/docs/pipelines) that maps the two.

Without a file of your own, pick a recording from [Labs](https://detection.studio/labs). The empty panel runs the rule on the recorded events of its log source and lists the attacks it matches first, then the other recordings in that log.

Evaluation runs in the browser on [RSigma](https://detection.studio/docs/rsigma), compiled to WebAssembly, and shows records, matches and the match rate. A regex box filters the raw lines. Check two limits before you trust a result.

- RSigma supports fewer pipeline features than pySigma. Pipelines it can't run are listed under "Pipelines not supported for sample data". They still apply to the converted query.
- A correlation rule counts events in a sliding window and reads their time from `@timestamp`, `timestamp`, `EventTime`, `TimeCreated` or `eventTime`. Splunk and ES|QL count in fixed buckets, so a burst that alerts here can split across two of theirs.

When a rule carries a SigmaHQ `regression_tests_path`, the Studio fetches that rule's regression events from the SigmaHQ repository and compares the match count with the expected one.

## Field actions

You can exclude a value, rename a field or drop it from the query by clicking the field in the converted query.

<Screenshot capture src="https://detection.studio/images/docs/studio/field-actions.png" alt="The field menu open on User in the Splunk query, offering Exclude a value, Rename field, Remove from query and Copy field name" caption="The menu for User in the Splunk query from the example above." />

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

## Rule browser

The [rule browser](https://detection.studio/browser) holds about 5,600 Sigma rules from seven publishers in groups that open and close, by log source, tactic, severity or last change. The arrow keys move through the list. Left and right close and open a group. Filters cover the publisher, purpose, severity, status, test events and attack recordings.

Beside the YAML are the rule's references, the recorded attacks that set it off and the rules that resemble it. **Share** gives a link that shows the rule in a chat, with its title, severity and detection. **Import to Studio** adds the rule to your workspace, with its test events if SigmaHQ has them.

| Publisher | Rules | License |
| --- | --- | --- |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | Detections, emerging threats, threat hunting and compliance | DRL 1.1 |
| [Labs](https://detection.studio/labs) | Behaviour in Labs' attack recordings | MIT |
| [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) | AI agent attack frameworks | MIT |
| [Rustinel](https://github.com/Karib0u/rustinel-rules) | Windows, Linux and macOS endpoints | DRL 1.1 |
| [Nebulock](https://github.com/Nebulock-Inc/macos-coresigma) | macOS | MIT |
| [1Password](https://github.com/1Password/1password-secops-detections) | 1Password's audit and sign-in logs | MIT or Apache 2.0 |
| [Huntress](https://github.com/huntresslabs/threat-intel) | Incidents they wrote about | MIT |

A rule that a publisher also gave to SigmaHQ is listed once, as SigmaHQ's. Hunting rules match ordinary activity too, so read their results by hand before you alert on one. Some 1Password rules have placeholders such as `%sensitive_vault_ids%`, which a [pipeline](https://detection.studio/docs/pipelines) fills in. Importing one adds that pipeline, with a `REPLACE_` value in each list to change to your own.

Labs' rules are drafts for behaviour that no SigmaHQ rule matched in its recordings. An AI assistant wrote them, all are `experimental`, and each says whether an attack recorded in Labs set it off. Test one against your own logs before you deploy it. Host names, accounts and addresses in the recordings are replaced.

## Sharing

Share copies a link that carries the workspace in the URL fragment: its files, open tabs, target, pipelines, output format and backend options. It leaves out sample data and evaluation results. The fragment is compressed JSON and is not sent to the server when the link is opened. Anyone holding the link can decode it, so treat it like the rules themselves. A shared workspace opens alongside the recipient's own, named with "(Imported)". Paste a link into "Import" to open it without following it.

## Exports

| Export entry | Result |
| --- | --- |
| Workspace files | A ZIP laid out for sigma-cli, with `rules/` (correlation rules included, so `sigma convert ./rules` finds them), `pipelines/`, `filters/` and a README naming the backend for the selected target |
| Convert all rules | Every rule converted with the current target, output format and options. Copy the result, download it as one file, or download a ZIP with one query per rule |

To run the export in CI, follow [Automated testing](https://detection.studio/docs/detection-as-code/testing).

## Working offline

The Studio keeps itself in the browser after the first visit, about 26 MB with one target. Opened again without a connection, from a tab or as an installed app, it edits, converts and tests rules as before.

- A target works offline once you have used it. **Download the other targets** under [Settings](https://detection.studio/settings), Offline use, stores the rest, a few megabytes more.
- With a connection you get the current version of the site. The stored one is for when the network fails or takes over 4 seconds.
- The rest of the site needs a connection: this handbook, the rule browser, Labs, and rules opened from GitHub.
- Clearing the browser's site data removes the stored copy along with your workspaces. To remove only the copy, untick **Keep the Studio on this computer** in the same place.

## Privacy and network calls

Conversion and evaluation run on your machine. Workspaces, files, sample data, settings and [file history](#file-history) are stored in the browser and are not uploaded. The Studio does make these network requests:

| Request | Host | Sends |
| --- | --- | --- |
| Pyodide runtime | cdn.jsdelivr.net | Nothing of yours |
| Backend packages for the selected target | pypi.org, files.pythonhosted.org | Package names and versions |
| SigmaHQ rules and regression events | cdn.jsdelivr.net | The rule path requested |
| A rule opened with `?rule=` | raw.githubusercontent.com | The rule's URL |
| Error and performance monitoring | Sentry | See below |

If your rules or events are sensitive, keep them out of the hosted Studio and convert them with sigma-cli locally, as [Automated testing](https://detection.studio/docs/detection-as-code/testing) does in CI. The production build reports errors and page performance to Sentry. It records a session replay for 10% of sessions and for every session with an error, with text masking turned off, so a replay can contain rule text and sample events shown on screen. Docs page votes go to Sentry too. Monitoring is disabled in automated browsers.
