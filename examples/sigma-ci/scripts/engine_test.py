"""Run each converted rule in a real query engine against its test events.

    python scripts/engine_test.py elasticsearch|loki|sqlite

For every rule, the events in tests/attacks/<rule>.jsonl must all match and
the events in tests/benign/windows.jsonl must not. Each events file is loaded
into its own index, stream or table, and the script points the query's source
clause at it. Everything else in the query is the backend's output, unchanged.
"""

import json, pathlib, re, sqlite3, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

ENGINES = {"elasticsearch": "esql", "loki": "loki", "sqlite": "sqlite"}
ES = "http://localhost:9200"
LOKI = "http://localhost:3100"


def convert(target: str, rule: pathlib.Path) -> str:
    out = subprocess.run(
        ["sigma", "convert", "-t", target, "--without-pipeline", "--filter", "filters/", str(rule)],
        check=True, capture_output=True, text=True,
    ).stdout
    return out.strip()


def http(method: str, url: str, body=None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        text = r.read()
    return json.loads(text) if text else {}


def run_elasticsearch(query: str, events: list[dict], name: str) -> int:
    index = f"test-{name}"
    try:
        http("DELETE", f"{ES}/{index}")
    except urllib.error.HTTPError:
        pass
    # Keyword fields, as an ECS integration would map them
    http("PUT", f"{ES}/{index}", {"mappings": {"dynamic_templates": [
        {"strings": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}]}})
    bulk = "".join(json.dumps({"index": {}}) + "\n" + json.dumps(e) + "\n" for e in events)
    req = urllib.request.Request(f"{ES}/{index}/_bulk?refresh=true", data=bulk.encode(), method="POST",
                                 headers={"Content-Type": "application/x-ndjson"})
    urllib.request.urlopen(req).read()
    query = re.sub(r"^from \*", f"from {index}", query)
    return len(http("POST", f"{ES}/_query", {"query": query})["values"])


def run_loki(query: str, events: list[dict], name: str) -> int:
    now = time.time_ns()
    name = f"{name}-{now}"  # a fresh stream per run
    stream = {"job": "windows", "test": name}
    values = [[str(now + i), json.dumps(e)] for i, e in enumerate(events)]
    http("POST", f"{LOKI}/loki/api/v1/push", {"streams": [{"stream": stream, "values": values}]})
    query = re.sub(r"^\{[^}]*\}", '{job="windows", test="%s"}' % name, query)
    params = urllib.parse.urlencode({"query": query, "start": str(now - 60 * 10**9), "limit": 1000})
    for _ in range(20):  # the push is visible to queries after a short delay
        result = http("GET", f"{LOKI}/loki/api/v1/query_range?{params}")["data"]["result"]
        if result:
            break
        time.sleep(0.5)
    return sum(len(s["values"]) for s in result)


def run_sqlite(query: str, events: list[dict], name: str) -> int:
    db = sqlite3.connect(":memory:")
    columns = sorted({k for e in events for k in e})
    db.execute(f"CREATE TABLE logs ({', '.join(columns)})")
    for e in events:
        db.execute(f"INSERT INTO logs VALUES ({', '.join('?' * len(columns))})", [e.get(c) for c in columns])
    return len(db.execute(query).fetchall())


def main(engine: str) -> int:
    target, run = ENGINES[engine], globals()[f"run_{engine}"]
    benign = [json.loads(l) for l in pathlib.Path("tests/benign/windows.jsonl").read_text().splitlines() if l]
    failed = 0
    for n, rule in enumerate(sorted(pathlib.Path("rules").glob("*.yml"))):
        query = convert(target, rule)
        attacks_file = pathlib.Path("tests/attacks") / f"{rule.stem}.jsonl"
        attacks = [json.loads(l) for l in attacks_file.read_text().splitlines() if l]
        hits = run(query, attacks, f"a{n}")
        noise = run(query, benign, f"b{n}")
        ok = hits == len(attacks) and noise == 0
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {engine} {rule.name}: {hits}/{len(attacks)} attacks, {noise} benign")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
