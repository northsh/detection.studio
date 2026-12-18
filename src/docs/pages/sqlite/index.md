---
icon: sqlite
title: SQLite
description: SQLite needs no server or licence. Load exported logs into a table and run Sigma rules over them as SQL.
badges: ["incident response", "offline hunting"]
---

SQLite suits incident response on a laptop with a set of exported logs. Each rule becomes one `SELECT` against a table named `logs`, with one column per field.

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

## Load the data

<Steps>

### Create the table

Declare text columns `COLLATE NOCASE`. Without it, `OriginalFileName='CertUtil.exe'` misses `certutil.exe`.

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

Export events as a JSON array, then let SQLite unpack them.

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

`readfile` is built into the `sqlite3` shell. If you have JSON lines instead, convert them with `jq -s . events.jsonl > events.json`.

### Run the rule

```bash
cat schema.sql load.sql | sqlite3 hunt.db
sqlite3 -header -column hunt.db "$(cat certutil.sql)"
```

</Steps>

## Case sensitivity

| Sigma | SQL | Case-insensitive? |
|---|---|---|
| `contains`, `endswith`, `startswith` | `LIKE '%x%' ESCAPE '\'` | Yes, for ASCII |
| Plain value | `Field='value'` | Only with `COLLATE NOCASE` |
| `re` | `REGEXP` | Needs a loaded regexp function |

> [!WARNING] REGEXP isn't built in
> SQLite parses `REGEXP` but ships no implementation. The `sqlite3` shell from recent releases includes one; Python's `sqlite3` module does not. Rules with `|re` error out until you register a function.

## Opinions

- **One table per log source.** Sysmon and Security logs share few columns. Separate tables keep the rules simple.
- **Use the `zircolite` format for many rules.** It writes a JSON ruleset that [Zircolite](https://github.com/wagga40/Zircolite) runs over EVTX directly.
- **Add indexes on `Image` and `EventID`.** On ten million rows, an index turns a query that takes seconds into one that takes milliseconds.

## From EVTX to SQLite

[evtx_dump](https://github.com/omerbenamram/evtx) parses Windows event logs on every core, and [sqlite-utils](https://sqlite-utils.datasette.io/) loads the result. The `--flatten` option turns nested keys into columns.

```bash
evtx_dump -o jsonl --separate-json-attributes Security.evtx > security.jsonl
sqlite-utils insert hunt.db logs security.jsonl --nl --flatten
```

`--separate-json-attributes` keeps `EventID` a plain number. Add `--recover-records` to recover records left in the file's free space after a log was cleared.

## Tools built on the same idea

| Tool | Use it for |
|---|---|
| [Zircolite](https://github.com/wagga40/Zircolite) | Running Sigma rules as SQL over EVTX, JSON or a saved database. |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | Fast keyword search and Sigma hunting across a folder of EVTX files. |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | A timeline of an incident, with noisy rules off by default. |

- **Load once with Zircolite and hunt many times.** `--unified-db --no-event-filter --dbfile case.db` saves every event, and `--db-input` replays new rules against that file. Without `--no-event-filter`, the first ruleset's prefilter drops events that later rules need.
- **Give Chainsaw a mapping file.** Sigma hunting needs `--mapping mappings/sigma-event-logs-all.yml`, which tells Chainsaw where each Sigma field lives in the event.
- **Hayabusa only loads the rules it needs.** It reads the channel of each file and skips rules for channels that are not present. Merged files need `--scan-all-evtx-files`.

> [!NOTE] LIKE folds case for ASCII only
> `LIKE` matches `CERTUTIL` and `certutil`, but not accented or non-Latin letters in different cases. The `cased` modifier converts to `GLOB`, which always compares with case.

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
