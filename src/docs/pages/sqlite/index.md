---
icon: sqlite
title: SQLite
description: Run Sigma rules over exported logs, with no server.
badges: ["incident response", "offline hunting"]
---

During incident response you often have a set of exported logs on a laptop and no SIEM to load them into. SQLite fills that gap, because it runs from a single file and needs no server.

The [SQLite backend](https://github.com/SigmaHQ/pySigma-backend-sqlite) turns each Sigma rule into one `SELECT` statement against a table named `logs`, which has one column per field. The [pipeline](/docs/pipelines) in the example below also chooses the columns to return, sorts the newest events first and limits the output to 100 rows.

```sigma live targets="sqlite" [Certutil download]
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
```
```yaml pipeline focus="8-13"
name: Columns, order & limit
priority: 100
allowed_backends:
  - sqlite
postprocessing:
  - id: select_columns
    type: replace
    pattern: ^SELECT \*
    replacement: SELECT timestamp, Image, OriginalFileName, CommandLine
  - id: order_and_limit
    type: embed
    prefix: ''
    suffix: ' ORDER BY timestamp DESC LIMIT 100'
```

## Loading data

The converted query expects a `logs` table with the Sigma field names as columns, so the first job is to build that table from your exported events. The steps below create the table, import a JSON export and run a rule against it.

<Steps>

### Create the table

SQLite compares text with case by default, while Sigma expects comparisons that ignore case. Declare the text columns with [`COLLATE NOCASE`](https://www.sqlite.org/datatype3.html#collation) to close that gap. Without it, `OriginalFileName='CertUtil.exe'` misses an event that records the name as `certutil.exe`.

```sql [schema.sql]
CREATE TABLE logs (
  timestamp        TEXT,
  EventID          INTEGER,
  Image            TEXT COLLATE NOCASE,
  OriginalFileName TEXT COLLATE NOCASE,
  CommandLine      TEXT COLLATE NOCASE,
  ParentImage      TEXT COLLATE NOCASE,
  User             TEXT COLLATE NOCASE
);
```

### Import JSON

Export the events as a JSON array. SQLite can then unpack the array with `json_each` and pull each field out with `json_extract`, so you need no separate import tool.

```sql [load.sql]
INSERT INTO logs
SELECT
  json_extract(value, '$.timestamp'),
  json_extract(value, '$.EventID'),
  json_extract(value, '$.Image'),
  json_extract(value, '$.OriginalFileName'),
  json_extract(value, '$.CommandLine'),
  json_extract(value, '$.ParentImage'),
  json_extract(value, '$.User')
FROM json_each(readfile('events.json'));
```

The `readfile` function is built into the `sqlite3` shell, so this script works there without extensions. If your export is in JSON lines format instead of an array, convert it first with `jq -s . events.jsonl > events.json`.

### Run the rule

Create the database from the two scripts, then pass the converted rule to `sqlite3`. In this example the converted query is saved as `certutil.sql`.

```bash
cat schema.sql load.sql | sqlite3 hunt.db
sqlite3 -header -column hunt.db "$(cat certutil.sql)"
```

> [!TIP] Check the time range first
> Before running rules, query `SELECT min(timestamp), max(timestamp) FROM logs`. A busy server's Security log can roll over in hours, and a rule that finds nothing over a two-hour export proves much less than one that finds nothing over a month.

</Steps>

## Case sensitivity

Sigma treats most comparisons as case-insensitive, but SQLite applies different rules to different operators. Which one the backend uses depends on the modifier in the rule, so the same field can ignore case in one rule and respect it in another. The table shows how each kind of comparison converts and when it ignores case.

| Sigma | SQL | Case-insensitive? |
|---|---|---|
| `contains`, `endswith`, `startswith` | `LIKE '%x%' ESCAPE '\'` | Yes, for ASCII |
| Plain value | `Field='value'` | Only with `COLLATE NOCASE` |
| `re` | `REGEXP` | Needs a loaded regexp function |

> [!WARNING] REGEXP isn't built in
> SQLite parses the `REGEXP` operator, but it ships no implementation for it. The `sqlite3` shell from recent releases includes one, while Python's `sqlite3` module does not. Rules that use `|re` fail with an error until you register a function.

`LIKE` has one more limit. It matches both `CERTUTIL` and `certutil`, but it folds case only for ASCII letters, so accented or non-Latin names written in a different case do not match. The `cased` modifier converts to `GLOB` instead, which always compares with case.

## Organising the database

A single table works for one rule and one log, but a real investigation brings several [log sources](/docs/sources) and many rules. A few choices made early keep the database fast and the rules simple as the case grows.

Use one table for each log source. Sysmon and Security logs share few columns, so a combined table is mostly empty cells, and the rules have to filter out events from the other source. Separate tables avoid both problems.

Add indexes on `Image` and `EventID` before you run rules over a large export. On ten million rows, an index turns a query that takes seconds into one that takes milliseconds.

When you need to run many rules, use the `zircolite` output format. It writes a JSON ruleset that [Zircolite](https://github.com/wagga40/Zircolite) runs over EVTX files directly, so you skip the manual loading steps.

## EVTX to SQLite

Windows event logs usually arrive as EVTX files, which SQLite cannot read. Two tools bridge the gap. [evtx_dump](https://github.com/omerbenamram/evtx) parses the files using every CPU core, and [sqlite-utils](https://sqlite-utils.datasette.io/) loads the output into a table. The `--flatten` option turns nested keys into separate columns, which gives the rules the flat field names they expect.

```bash
evtx_dump -o jsonl --separate-json-attributes Security.evtx > security.jsonl
sqlite-utils insert hunt.db logs security.jsonl --nl --flatten
```

The `--separate-json-attributes` option keeps `EventID` as a plain number, so rules can compare it directly. If an attacker cleared the log, add `--recover-records` to recover records that were left in the file's free space.

> [!FIELD] Microsoft, 2017
> NotPetya [cleared the System, Setup, Security and Application logs](https://www.microsoft.com/en-us/security/blog/2017/06/27/new-ransomware-old-techniques-petya-adds-worm-capabilities/) and deleted the NTFS journal. Clearing the Security log writes event 1102, which SigmaHQ's [Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml) rule looks for, and older records often survive in the file for `--recover-records` to find.

## Related tools

Several open source tools run Sigma rules over exported logs without a SIEM, and they are worth knowing when SQLite alone is too manual. Each one is built for a slightly different job.

| Tool | Use it for |
|---|---|
| [Zircolite](https://github.com/wagga40/Zircolite) | Running Sigma rules as SQL over EVTX, JSON or a saved database. |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | Fast keyword search and Sigma hunting across a folder of EVTX files. |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | A timeline of an incident, with noisy rules off by default. |

With Zircolite you can load the logs once and hunt many times. The options `--unified-db --no-event-filter --dbfile case.db` save every event to a database file, and `--db-input` later runs new rules against that file. The `--no-event-filter` option matters here, because without it the first ruleset's prefilter drops events that later rules need.

Chainsaw needs a mapping file for Sigma hunting. Pass `--mapping mappings/sigma-event-logs-all.yml`, which tells Chainsaw where each Sigma field lives in the event.

Hayabusa only loads the rules it needs. It reads the channel of each file and skips rules for channels that are not present, which saves time on ordinary exports. A file that merges several channels confuses this check, so for merged files add `--scan-all-evtx-files`.

## References

- [SQLite: Datatypes and collation](https://www.sqlite.org/datatype3.html#collation)
- [SQLite: LIKE and REGEXP](https://www.sqlite.org/lang_expr.html#like)
- [SQLite: JSON functions](https://www.sqlite.org/json1.html)
- [SQLite CLI: readfile](https://www.sqlite.org/cli.html#file_i_o_functions)
- [pySigma SQLite backend](https://github.com/SigmaHQ/pySigma-backend-sqlite)
- [Zircolite](https://github.com/wagga40/Zircolite)
- [evtx (evtx_dump)](https://github.com/omerbenamram/evtx)
- [sqlite-utils CLI](https://sqlite-utils.datasette.io/en/stable/cli.html)
- [Chainsaw](https://github.com/WithSecureLabs/chainsaw)
- [Hayabusa](https://github.com/Yamato-Security/hayabusa)
- [Microsoft: Petya adds worm capabilities (2017)](https://www.microsoft.com/en-us/security/blog/2017/06/27/new-ransomware-old-techniques-petya-adds-worm-capabilities/)
- [SigmaHQ: Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml)
