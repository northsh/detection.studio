var e=`---
icon: hunt
title: Baselining and rarity
description: Stack-count a behaviour rule across the fleet, approve what belongs with a filter keyed on fields an attacker can't produce, and score tempo where a query can't.
---

Your new [behaviour rule](/docs/behaviour) catches the activity you were looking for, but legitimate software does the same thing. Before you start paging people, run the rule as a hunt and count the matches across your fleet. That baseline helps you decide which rows to approve for a filter file.

Sometimes the clue lies in a pattern across many events, such as the pace of an agent's commands. Where a query can't express that pattern or rate, a model outside the SIEM can score it.

## Baselining a behaviour rule

<Flow title="Baselining rundll32 without arguments" :steps="[
  { label: 'Hunt', kind: 'query', sub: 'rule as a 35-day search' },
  { label: 'Stack count', kind: 'query', sub: 'by parent and account', via: 'stats' },
  { label: 'Triage', kind: 'action', sub: 'rows under 1% of hosts', via: 'review' },
  { label: 'Filter file', kind: 'file', sub: 'approved rows', via: 'pull request', accent: true },
  { label: 'Alerts', kind: 'event', sub: 'everything else', via: 'sigma convert' },
]" />

If you approve each row in the stack count, you'll approve any intruders already on the network too. Consider \`rundll32.exe\` started without arguments, which loads nothing. SigmaHQ's [no-parameters rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) ties it to Cobalt Strike beacons ([T1218.011](https://attack.mitre.org/techniques/T1218/011/)). Some software does it too.

## Stack-counting the fleet

Search at least 35 days, as this hand-written SPL does, so Patch Tuesday and month-end jobs appear. Splunk's [PEAK baseline hunting](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting) suggests 30 to 90 days for most sources, and a separate baseline for each group of similar systems, such as desktops and application servers. The [Sentinel](/docs/sentinel#filters-or-watchlists) and [Elastic](/docs/elastic#hunting-with-esql) pages run the same hunt.

\`\`\`spl
index=sysmon EventCode=1 OriginalFileName=RUNDLL32.EXE earliest=-35d
  (CommandLine="*rundll32.exe" OR CommandLine="*rundll32.exe\\"" OR CommandLine="*rundll32")
| stats count dc(host) AS hosts values(User) AS users BY ParentImage
| sort - hosts
\`\`\`

On 4,000 hosts, one row covers most of the fleet:

| ParentImage | Hosts | Users | Verdict |
| --- | --- | --- | --- |
| \`C:\\Program Files\\Contoso\\Updater\\updater.exe\` | 3,912 | \`NT AUTHORITY\\SYSTEM\` | Approve |
| \`C:\\ProgramData\\Contoso\\Updater\\updater.exe\` | 2 | \`NT AUTHORITY\\SYSTEM\` | Investigate |
| \`C:\\Users\\Public\\updater.exe\` | 1 | \`CONTOSO\\alice\` | Investigate |

## Approving by process name

A filter on the file name is the quickest way to approve the updater. The rule also matches \`OriginalFileName\`, so a [renamed](/docs/deeper/renamed) rundll32 still fires.

\`\`\`sigma live exercise focus="10-14"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\updater.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\\"C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\ProgramData\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"}
]
\`\`\`
\`\`\`yaml filter focus="9-11"
title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage|endswith: '\\updater.exe'
  condition: not selection
\`\`\`

Two of four events go wrong, as anyone can name a file \`updater.exe\`. Before reading on, try to fix the filter so only the approved row is excluded.

## Approving by path and account

> [!SUCCESS]- Show the answer
> \`C:\\Program Files\` needs administrator rights and \`SYSTEM\` needs elevation, while any user can write to \`C:\\ProgramData\`, so that row stays an alert.

\`\`\`sigma live focus="2"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\updater.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\\"C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\ProgramData\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"}
]
\`\`\`
\`\`\`yaml filter focus="2-4,11-13"
title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
# review-by: 2027-06-18, or at the next golden image release
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Updater\\updater.exe'
    User: 'NT AUTHORITY\\SYSTEM'
  condition: not selection
\`\`\`

In the Defender tab the account splits into \`AccountName\` and \`AccountDomain\`, and where the endpoint detection and response (EDR) agent records the parent's code signer, that signer makes a third field. Rerun the hunt when the golden image changes and diff it against this file in a pull request.

[Executable identity](/docs/executable-identity#choosing-the-key) ranks the fields a filter key can use by how stable they are and whether an attacker can produce them.

<Cards>
<Card href="/docs/filtering">Filter files and their expiry.</Card>
</Cards>

## Scoring anomalies in Python

Sigma can't compute a rate across rows, so score session tempo in a script. This one scores 5-minute sessions with scikit-learn on a Basic cluster, where Elastic's anomaly jobs need Platinum, and writes the scores back. Use [RITA](https://github.com/activecm/rita) for beacons.

\`\`\`python
import sys
from collections import defaultdict
from datetime import datetime, timezone
import numpy as np
from sklearn.ensemble import IsolationForest
from elasticsearch import Elasticsearch, helpers

ESQL = """FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 1 hour AND event.type == "start"
| KEEP @timestamp, host.name, user.name, process.command_line
| SORT @timestamp | LIMIT 10000"""

def fetch(es):
    resp = es.esql.query(query=ESQL)
    names = [c["name"] for c in resp["columns"]]
    for row in resp["values"]:
        r = dict(zip(names, row))
        ts = datetime.fromisoformat(r["@timestamp"].replace("Z", "+00:00")).timestamp()
        yield r["host.name"], r["user.name"], ts, r["process.command_line"]

def features(events):
    sessions = defaultdict(list)  # (host, user, 5-minute window) -> events
    for host, user, ts, cmd in events:
        sessions[(host, user, int(ts // 300) * 300)].append((ts, cmd))
    keys, rows = [], []
    for key, ev in sessions.items():
        ts = sorted(t for t, _ in ev)
        gap = float(np.median(np.diff(ts))) if len(ts) > 1 else 300.0
        keys.append(key)
        rows.append([len(ev), len({c for _, c in ev}), np.log10(gap + 0.01)])
    return keys, np.array(rows)

def score(X):
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=0)
    model.fit(X)
    return model.score_samples(X)  # lower = more anomalous, about -1 to 0

def write(es, keys, X, scores):
    actions = ({"_index": "anomaly-scores-" + datetime.now(timezone.utc).strftime("%Y.%m.%d"),
                "_source": {"@timestamp": datetime.fromtimestamp(w, timezone.utc).isoformat(),
                            "host": {"name": h}, "user": {"name": u},
                            "command_count": int(x[0]), "distinct_commands": int(x[1]),
                            "median_gap_s": round(10 ** x[2] - 0.01, 3), "anomaly_score": round(float(s), 3)}}
               for (h, u, w), x, s in zip(keys, X, scores))
    return helpers.bulk(es, actions)

def synthetic(rng):
    base = 1_800_000_000  # human sessions: 3 to 40 commands, gaps of 2 to 60 seconds
    for i in range(400):
        t, n = base + i * 300, rng.integers(3, 40)
        for g in rng.exponential(15, n) + 2:
            t += g
            yield f"ws{i % 40:02d}.contoso.com", f"user{i % 25}", t, f"cmd{rng.integers(0, 12)}"
    for i in range(4):  # agent sessions: 30 to 60 distinct commands, sub-second gaps
        t = base + 120_000 + i * 300
        for j in range(rng.integers(30, 60)):
            t += rng.uniform(0.2, 0.9)
            yield "srv01.contoso.com", "svc_build", t, f"agentcmd{j}"

if __name__ == "__main__":
    if len(sys.argv) > 1:  # python score.py https://es.example.com:9200
        es = Elasticsearch(sys.argv[1], api_key=input("API key: "))
        keys, X = features(fetch(es))
        print(write(es, keys, X, score(X)))
    else:
        keys, X = features(synthetic(np.random.default_rng(7)))
        s = score(X)
        print(f"{len(keys)} sessions; score min {s.min():.3f}, median {np.median(s):.3f}")
        for i in np.argsort(s)[:6]:
            print(f"{s[i]:.3f}  {keys[i][0]:<18} {keys[i][1]:<9} cmds={int(X[i,0]):>2} "
                  f"distinct={int(X[i,1]):>2} median_gap={10 ** X[i,2] - 0.01:.2f}s")
\`\`\`

Run \`python score.py https://es.example.com:9200\` from cron every 5 minutes, or with no argument to score synthetic sessions. It pulls raw rows because ES|QL can't aggregate a median gap. It also logs the gap so 0.3 and 3 seconds aren't neighbours.

\`\`\`text
684 sessions; score min -0.828, median -0.439
-0.828  srv01.contoso.com  svc_build cmds=41 distinct=41 median_gap=0.49s
-0.824  srv01.contoso.com  svc_build cmds=39 distinct=39 median_gap=0.49s
-0.816  srv01.contoso.com  svc_build cmds=37 distinct=37 median_gap=0.54s
-0.794  srv01.contoso.com  svc_build cmds=32 distinct=32 median_gap=0.61s
-0.627  ws38.contoso.com   user13    cmds= 2 distinct= 2 median_gap=2.09s
-0.625  ws38.contoso.com   user8     cmds= 1 distinct= 1 median_gap=300.00s
\`\`\`

The four agent sessions rank first. The one-command session at -0.625 is rare and harmless, so the alert rule also requires a short gap.

\`\`\`sigma live focus="2,8-9"
title: Machine-tempo command session
name: machine_tempo_session
logsource:
  product: anomaly
  service: isolation_forest
detection:
  selection:
    anomaly_score|lt: -0.7
    median_gap_s|lt: 1
  condition: selection
level: low
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "agent session", "host": "srv01.contoso.com", "anomaly_score": -0.828, "median_gap_s": 0.49, "command_count": 41},
  {"_expect": false, "_note": "rare but slow", "host": "ws38.contoso.com", "anomaly_score": -0.625, "median_gap_s": 300.0, "command_count": 1},
  {"_expect": false, "_note": "fast but common", "host": "ws12.contoso.com", "anomaly_score": -0.41, "median_gap_s": 0.8, "command_count": 3},
  {"_expect": false, "_note": "ordinary session", "host": "ws05.contoso.com", "anomaly_score": -0.44, "median_gap_s": 14.2, "command_count": 12}
]
\`\`\`

Before reading on, try \`anomaly_score|lt: -0.6\` alone and see which session matches. Point the rule at \`anomaly-scores-*\` with a [pipeline](/docs/data-quality/field-mapping) that sets the index. Keep it at \`level: low\` so it routes to the risk bucket. To chain it, add \`machine_tempo_session\` to the [weak-signal correlation](/docs/correlation#chaining-weak-signals)'s \`rules\` and alias \`host.name\` to \`Computer\`.

The threshold uses raw \`score_samples\`, and \`contamination\` only moves \`offset_\`, so -0.7 keeps its meaning. Exclude CI and Ansible accounts with a [filter](/docs/filtering) but keep them in training, train on a rolling week, and run the rule as a hunting feed for two weeks before it joins a correlation with other weak signals.

## Platform notes

| Platform | Built-in option | Sigma equivalent |
| --- | --- | --- |
| Elastic Security | New terms rule, for a value seen for the first time | None, as the [Elastic guide](/docs/elastic#rule-types) notes |
| Elastic Security | Anomaly detection jobs | None, and they need a Platinum licence, so the script above uses scikit-learn |

## References

- [Splunk: PEAK baseline hunting](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting)
- [SigmaHQ: Rundll32 execution without parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [scikit-learn source: IsolationForest offset_ and contamination](https://github.com/scikit-learn/scikit-learn/blob/main/sklearn/ensemble/_iforest.py)
- [Active Countermeasures: RITA](https://github.com/activecm/rita)
`;export{e as default};
//# sourceMappingURL=baselining-PbAaPzrL.js.map