"""Run a Zircolite-format ruleset from the SQLite backend against hunt.db.

    sigma convert -t sqlite -f zircolite -p tables.yml -s <rules> > rules.json
    python3 sweep.py rules.json [hunt.db]

Prints one line per rule that matched, highest level first, then a count of
rules that failed to run (a missing column or an unsupported construct).
"""

import json
import re
import sqlite3
import sys

LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def regexp(pattern, value):
    return value is not None and re.search(pattern, str(value)) is not None


def main():
    rules = json.load(open(sys.argv[1], encoding="utf-8"))
    db = sqlite3.connect(sys.argv[2] if len(sys.argv) > 2 else "hunt.db")
    db.create_function("regexp", 2, regexp, deterministic=True)
    hits, failed = [], []
    for rule in rules:
        try:
            rows = sum(len(db.execute(sql).fetchall()) for sql in rule["rule"])
        except sqlite3.Error as error:
            failed.append((rule["title"], str(error)))
            continue
        if rows:
            hits.append((LEVELS.get(rule.get("level"), 5), rule.get("level"), rows, rule["title"]))
    for _, level, rows, title in sorted(hits):
        print(f"{level:<14}{rows:>4}  {title}")
    print(f"\n{len(rules)} rules, {len(hits)} matched, {len(failed)} failed")
    for title, error in failed[:5]:
        print(f"  failed: {title}: {error}")


if __name__ == "__main__":
    main()
