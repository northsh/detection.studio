"""Which ATT&CK techniques can our log sources see, and which have live Sigma rules?

usage: python3 reach.py enterprise-attack.json sources.yml rules/

Observability comes from ATT&CK's analytics. An analytic is usable on a platform
we collect from when it reads any (optimistic) or all (strict) of its data
components from sources.yml. Rules count only when their logsource matches a
source we ingest, so a rule for a log nobody ships doesn't count as coverage.
"""
import json
import pathlib
import sys
from collections import Counter, defaultdict

import yaml

bundle = json.load(open(sys.argv[1]))["objects"]
sources = yaml.safe_load(open(sys.argv[2]))["sources"]
rule_files = sorted(pathlib.Path(sys.argv[3]).rglob("*.yml"))

live = [o for o in bundle if not o.get("revoked") and not o.get("x_mitre_deprecated")]
by_id = {o["id"]: o for o in live}
ext = lambda o: o["external_references"][0]["external_id"]
techniques = {ext(o): o for o in live if o["type"] == "attack-pattern"}

analytics = defaultdict(list)  # technique ID -> analytics in its detection strategies
for rel in live:
    if rel["type"] == "relationship" and rel["relationship_type"] == "detects":
        target = by_id.get(rel["target_ref"])
        if target and target["type"] == "attack-pattern":
            for ref in by_id.get(rel["source_ref"], {}).get("x_mitre_analytic_refs", []):
                if ref in by_id:
                    analytics[ext(target)].append(by_id[ref])


def needs(a):
    refs = a.get("x_mitre_log_source_references", [])
    return {ext(by_id[r["x_mitre_data_component_ref"]]) for r in refs if r["x_mitre_data_component_ref"] in by_id}


def observable(tid, srcs, test):
    have = defaultdict(set)  # platform -> data components we collect there
    for s in srcs.values():
        for p in s["platforms"]:
            have[p] |= set(s["components"])
    return any(needs(a) and any(test(needs(a), have[p]) for p in a.get("x_mitre_platforms", [])) for a in analytics[tid])


ANY = lambda need, have: bool(need & have)
ALL = lambda need, have: need <= have


def ingested(logsource):
    for s in sources.values():
        if all(logsource.get(k) in (v if isinstance(v, list) else [v]) for k, v in s["sigma"].items()):
            return True
    return False


live_rules, dead_rules, dead_by_source = Counter(), Counter(), Counter()
for f in rule_files:
    rule = yaml.safe_load(f.read_text())
    tids = {t.split(".", 1)[1].upper() for t in rule.get("tags", []) if t.lower().startswith("attack.t")}
    ls = rule.get("logsource", {})
    if ingested(ls):
        live_rules.update(tids)
    else:
        dead_rules.update(tids)
        dead_by_source["/".join(str(ls.get(k)) for k in ("product", "category", "service") if ls.get(k))] += 1

rows = defaultdict(lambda: [0, 0, 0, 0, 0])
for tid, t in techniques.items():
    for phase in t.get("kill_chain_phases", []):
        if phase["kill_chain_name"] == "mitre-attack":
            r = rows[phase["phase_name"]]
            r[0] += 1
            r[1] += observable(tid, sources, ANY)
            r[2] += observable(tid, sources, ALL)
            r[3] += live_rules[tid] > 0
            r[4] += live_rules[tid] == 1

print(f"{'Tactic':22} {'Techniques':>10} {'Seen (any)':>10} {'Seen (all)':>10} {'Rules':>6} {'One rule':>9}")
for tactic, r in sorted(rows.items(), key=lambda kv: -kv[1][2]):
    print(f"{tactic:22} {r[0]:>10} {r[1]:>10} {r[2]:>10} {r[3]:>6} {r[4]:>9}")
seen_any = sum(observable(t, sources, ANY) for t in techniques)
seen_all = sum(observable(t, sources, ALL) for t in techniques)
ruled = sum(live_rules[t] > 0 for t in techniques)
single = sum(live_rules[t] == 1 for t in techniques)
print(f"{'all techniques':22} {len(techniques):>10} {seen_any:>10} {seen_all:>10} {ruled:>6} {single:>9}")

print(f"\n{sum(dead_by_source.values())} of {len(rule_files)} rules read a log source we don't ingest:")
for src, n in dead_by_source.most_common(6):
    print(f"  {n:>4}  {src}")

for name in sources:
    rest = {n: s for n, s in sources.items() if n != name}
    lost = sorted(t for t in techniques if observable(t, sources, ALL) and not observable(t, rest, ALL))
    print(f"\nWithout {name}, {len(lost)} techniques go dark: {' '.join(lost[:8])}{' ...' if len(lost) > 8 else ''}")
