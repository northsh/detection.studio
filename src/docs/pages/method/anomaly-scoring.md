---
icon: tune
title: Anomaly scoring in Python
description: Score session tempo with scikit-learn outside the cluster and alert on the scores with Sigma.
badges: ["IsolationForest", "ES|QL", "bulk", "lt"]
---

Some behaviour only stands out as a rate, such as how quickly a session issues commands, and a Sigma rule can't compute a rate across rows. This page scores sessions with scikit-learn outside the cluster, writes the scores back to Elasticsearch, and alerts on them with an ordinary Sigma rule.

> [!TIP] Do this
> 1. Pull one hour of process starts with the `elasticsearch` client and group them by host, user and 5-minute window.
> 2. Fit `IsolationForest` on command count, distinct commands and median gap, then bulk-write the scores to `anomaly-scores-*`.
> 3. Alert on that index with the Sigma rule below, at `level: low`, and feed it into a [weak-signals correlation](/docs/method/weak-signals).
>
> `python score.py https://es.example.com:9200` from cron every 5 minutes. It runs on a Basic licence.

An autonomous attacker types at machine speed. A human operator runs a command, reads the output and thinks before the next one, while an agent issues thirty distinct commands with half a second between them. Tempo is expensive to change, because slowing an agent to human pace costs the attacker the speed that made the agent attractive in the first place. That puts it high on the [Pyramid of Pain](/docs/method), next to tool and behaviour indicators.

Measuring tempo needs some statistics, and Elastic's built-in anomaly detection jobs need a Platinum subscription or a trial. A scheduled Python script that reads the data, scores it with scikit-learn and writes the scores back gets you most of the way there on a Basic cluster. Once the scores are ordinary documents, you can alert on them with ordinary Sigma rules.

## The script

```python
"""Score per-session tempo with IsolationForest, outside Elasticsearch."""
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
```

The `fetch` function runs one [ES|QL](/docs/elastic) query through `es.esql.query` and computes the features in Python. ES|QL can count and count distinct values per bucket, but the median gap between events needs every timestamp, so the script pulls raw rows. Ten thousand rows an hour covers a small fleet, and for anything bigger you'd page with `search_after` or narrow the `WHERE` to interactive shells.

The gap is stored as `log10` because tempo spans four orders of magnitude, from 0.2 seconds to 300. Without the log, IsolationForest spends nearly all its splits on the slow end and treats 0.3 and 3 seconds as neighbours, which is the one difference we care about.

## Output on synthetic data

You can try the script without an Elasticsearch server. The run below comes from its `synthetic()` generator, which produces 400 human sessions with gaps of 2 seconds or more and four agent sessions on one build server with gaps of 0.2 to 0.9 seconds. `score_samples` returns lower values for more anomalous rows.

```text
684 sessions; score min -0.828, median -0.439
-0.828  srv01.contoso.com  svc_build cmds=41 distinct=41 median_gap=0.49s
-0.824  srv01.contoso.com  svc_build cmds=39 distinct=39 median_gap=0.49s
-0.816  srv01.contoso.com  svc_build cmds=37 distinct=37 median_gap=0.54s
-0.794  srv01.contoso.com  svc_build cmds=32 distinct=32 median_gap=0.61s
-0.627  ws38.contoso.com   user13    cmds= 2 distinct= 2 median_gap=2.09s
-0.625  ws38.contoso.com   user8     cmds= 1 distinct= 1 median_gap=300.00s
```

The four agent sessions rank first, and a clear gap separates them from the next row at -0.627. The next two rows show the weakness, though. A session with one command is also an outlier, because it is rare in this data. Synthetic data is cleaner than yours will be, so read the gap from your own first week of scores before you pick a threshold.

## Alerting on the scores

The scores are documents with a timestamp, a host and a user, so a Sigma rule with a custom `logsource` can alert on them, using the `lt` modifier to compare numbers. Score alone would flag the one-command sessions above, so the rule also requires a sub-second median gap, which turns "rare" into "rare and fast".

```sigma live targets="splunk,esql" focus="7-9"
title: Machine-tempo command session
logsource:
  product: anomaly
  service: isolation_forest
detection:
  selection:
    anomaly_score|lt: -0.7
    median_gap_s|lt: 1
  condition: selection
level: low
```
```json events
[
  {"_expect": true, "_note": "agent session", "host": "srv01.contoso.com", "anomaly_score": -0.828, "median_gap_s": 0.49, "command_count": 41},
  {"_expect": false, "_note": "rare but slow", "host": "ws38.contoso.com", "anomaly_score": -0.625, "median_gap_s": 300.0, "command_count": 1},
  {"_expect": false, "_note": "fast but common", "host": "ws12.contoso.com", "anomaly_score": -0.41, "median_gap_s": 0.8, "command_count": 3},
  {"_expect": false, "_note": "ordinary session", "host": "ws05.contoso.com", "anomaly_score": -0.44, "median_gap_s": 14.2, "command_count": 12}
]
```

Before reading on, try to write the rule with `anomaly_score|lt: -0.6` and no gap condition, and see which test events it flags. The one-command session at -0.625 matches, and in production most false positives look like that one, rare without being hostile.

You should point the converted query at `anomaly-scores-*` with a [pipeline](/docs/pipelines) that sets the index, and keep the rule at `level: low`, because a fast session alone shouldn't page anyone. Give it a `name` instead and count it as one input in the [weak-signals correlation](/docs/method/weak-signals), next to discovery commands and new outbound destinations from the same host.

The threshold is yours to set, and `contamination` won't move it. In scikit-learn, `score_samples` ignores that parameter, which only sets `offset_`, the cut-off `predict` uses. With `contamination="auto"` the offset is -0.5, and `decision_function` returns `score_samples - offset_`, so it puts the model's own boundary at 0. You should store the raw `score_samples` value, as the script does, so the `-0.7` in the rule means the same thing after you change `contamination`.

## Limits

IsolationForest finds rows that are easy to isolate, and it knows nothing about intent, so a fast CI job, an Ansible run or an administrator pasting a script all score like an agent. It's best to exclude known automation accounts with a [filter](/docs/pipelines/filters) on the alert rule and keep them in the training data so the model learns what normal fast activity looks like.

It also misses anything that looks normal row by row. Beaconing that opens one ordinary connection every 60 seconds produces sessions that are each unremarkable, and catching it needs a periodicity test across sessions, which this feature set doesn't measure. An agent told to sleep two to ten seconds between commands passes too.

For beaconing, you're better off with [RITA](https://github.com/activecm/rita), which reads Zeek connection logs and has beaconing detection built in. Active Countermeasures' post on [detecting beacons with jitter](https://www.activecountermeasures.com/detecting-beacons-with-jitter/) makes the case for windows of an hour or a day, as random jitter around a 60-second interval still averages out to about 60 connections an hour. Give RITA's top results a `name` and count them in the same weak-signals correlation as this rule.

Finally, the model needs a few hundred sessions to be stable. With fewer rows, the score scale shifts from run to run, so a fixed threshold drifts. The script fits and scores the same hour with a fixed `random_state`, which suits a busy fleet, but a small one is better trained on a rolling week and scored on the last hour only.

> [!NOTE] In-cluster inference
> [eland](https://github.com/elastic/eland) can import scikit-learn models into Elasticsearch for use in an ingest pipeline. Check your licence tier before you plan on that, because the script above runs on Basic by scoring outside the cluster.

Given those limits, you'll want to run this as a hunting feed for two weeks before any rule fires on it. Look at the top ten sessions each day, add filters for the automation you find, and only then wire the rule into the correlation.

## References

- [scikit-learn: IsolationForest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Elasticsearch Python client: helpers](https://elasticsearch-py.readthedocs.io/en/stable/helpers.html)
- [Sigma specification: modifiers appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md)
- [eland on GitHub](https://github.com/elastic/eland)
- [scikit-learn source: IsolationForest offset_ and contamination](https://github.com/scikit-learn/scikit-learn/blob/main/sklearn/ensemble/_iforest.py)
- [Active Countermeasures: RITA](https://github.com/activecm/rita)
- [Active Countermeasures: Detecting beacons with jitter](https://www.activecountermeasures.com/detecting-beacons-with-jitter/)
