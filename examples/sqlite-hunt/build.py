"""Build hunt.db from events.jsonl: one table per Sigma log source.

    python3 build.py            # writes hunt.db next to this file

Sysmon event 1 goes to `process_creation`, the Security log to `security`.
Every text column is COLLATE NOCASE, so `=` ignores case the way Sigma expects.
Columns follow the full Sysmon event 1 and 4624/4625 field lists, so SigmaHQ
rules that name a field this sample never fills still prepare and return nothing.
"""

import json
import pathlib
import sqlite3

HERE = pathlib.Path(__file__).parent

TABLES = {
    "process_creation": {
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "integers": ["EventID", "ProcessId", "ParentProcessId", "TerminalSessionId"],
        "text": [
            "timestamp", "Computer", "Channel", "RuleName", "UtcTime", "ProcessGuid",
            "Image", "FileVersion", "Description", "Product", "Company",
            "OriginalFileName", "CommandLine", "CurrentDirectory", "User", "LogonGuid",
            "LogonId", "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentImage",
            "ParentCommandLine", "ParentUser",
        ],
        "indexes": ["Image", "ParentImage", "Computer", "timestamp"],
    },
    "security": {
        "channel": "Security",
        "integers": ["EventID", "LogonType", "IpPort", "KeyLength"],
        "text": [
            "timestamp", "Computer", "Channel", "SubjectUserSid", "SubjectUserName",
            "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName",
            "TargetDomainName", "TargetLogonId", "LogonProcessName",
            "AuthenticationPackageName", "WorkstationName", "LogonGuid",
            "TransmittedServices", "LmPackageName", "ProcessId", "ProcessName",
            "IpAddress", "ImpersonationLevel", "Status", "SubStatus", "FailureReason",
            "ElevatedToken",
        ],
        "indexes": ["EventID", "IpAddress", "TargetUserName", "timestamp"],
    },
}


def main():
    db_path = HERE / "hunt.db"
    db_path.unlink(missing_ok=True)
    db = sqlite3.connect(db_path)
    by_channel = {}
    for name, t in TABLES.items():
        cols = [f'"{c}" INTEGER' for c in t["integers"]]
        cols += [f'"{c}" TEXT COLLATE NOCASE' for c in t["text"]]
        db.execute(f'CREATE TABLE "{name}" ({", ".join(cols)})')
        for c in t["indexes"]:
            db.execute(f'CREATE INDEX "{name}_{c}" ON "{name}" ("{c}")')
        by_channel[t["channel"]] = (name, t["integers"] + t["text"])

    counts = dict.fromkeys(TABLES, 0)
    with open(HERE / "events.jsonl", encoding="utf-8") as f:
        for line in f:
            event = json.loads(line)
            table, columns = by_channel[event["Channel"]]
            unknown = event.keys() - set(columns)
            if unknown:
                raise SystemExit(f"{table} has no column for {sorted(unknown)}")
            values = [event.get(c) for c in columns]
            marks = ", ".join("?" * len(columns))
            names = ", ".join(f'"{c}"' for c in columns)
            db.execute(f'INSERT INTO "{table}" ({names}) VALUES ({marks})', values)
            counts[table] += 1
    db.commit()
    db.close()
    for table, n in counts.items():
        print(f"{table}: {n} rows")


if __name__ == "__main__":
    main()
