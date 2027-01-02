"""Counts how Labs and SigmaHQ overlap, for the diagrams on /docs/labs/overlap.

    uv run --with pyyaml python scripts/labs-overlap.py ../labs-private verdicts/

Reads the private Labs repository and writes counts only: no test, no event, and one corrected rule as the example.
A test counts as matched by a rule that matched in its recordings at the level asked for, whatever the event showed.
The verdict on each rule (same, part or new) comes from a model that read it beside the other set's closest rules.
"""

import json
import sys
from collections import Counter
from pathlib import Path

import yaml

LEVELS = ["informational", "low", "medium", "high", "critical"]
FLOORS = {"any": 0, "medium": 2, "high": 3}
OWN = 1001  # the first number of Labs' own tests
PLATFORMS = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "kubernetes": "Kubernetes"}
ROUTERS = {"cisco", "fortigate", "fortios", "huawei", "juniper", "paloalto"}
PRODUCTS = {
    "aws": ("Cloud and SaaS", "AWS"),
    "gcp": ("Cloud and SaaS", "Google Cloud"),
    "okta": ("Cloud and SaaS", "Okta"),
    "onelogin": ("Cloud and SaaS", "OneLogin"),
    "keycloak": ("Apps and network", "Keycloak"),
    "teleport": ("Apps and network", "Teleport"),
    "m365": ("Cloud and SaaS", "Microsoft 365"),
    "github": ("Cloud and SaaS", "GitHub"),
    "gitlab": ("Cloud and SaaS", "GitLab"),
    "bitbucket": ("Cloud and SaaS", "Bitbucket"),
    "snowflake": ("Cloud and SaaS", "Snowflake"),
    "postgresql": ("Apps and network", "Databases"),
    "openbao": ("Apps and network", "OpenBao"),
    "qualys": ("Apps and network", "Qualys"),
    "opencanary": ("Apps and network", "OpenCanary"),
    "rpc_firewall": ("Apps and network", "RPC Firewall"),
    "zeek": ("Apps and network", "Zeek"),
}
# Rules for a kind of log, whatever wrote it
LOGS = {
    "webserver": ("Apps and network", "Web servers"),
    "apache": ("Apps and network", "Web servers"),
    "nginx": ("Apps and network", "Web servers"),
    "database": ("Apps and network", "Databases"),
    "antivirus": ("Apps and network", "Antivirus"),
    "proxy": ("Apps and network", "Web proxies"),
    "dns": ("Apps and network", "DNS"),
    "firewall": ("Apps and network", "Firewalls and routers"),
    "netflow": ("Apps and network", "Firewalls and routers"),
}
EXAMPLE = "b7916c2a"  # the start of the id of the corrected rule shown as a diff


def product(name: str | None, log: str | None) -> tuple[str, str]:
    """The group and the product of a rule, from its log source"""
    if name in PLATFORMS:
        return PLATFORMS[name], PLATFORMS[name]
    if name == "azure":
        return ("Cloud and SaaS", "Azure") if log == "activitylogs" else ("Cloud and SaaS", "Entra ID")
    if name == "gcp" and (log or "").startswith("google_workspace"):
        return "Cloud and SaaS", "Google Workspace"
    if name == "cisco" and log == "duo":
        return "Cloud and SaaS", "Cisco Duo"
    if name in ROUTERS:
        return "Apps and network", "Firewalls and routers"
    if name in PRODUCTS:
        return PRODUCTS[name]
    if name in (None, "web"):
        return LOGS[log or ""]
    return "Apps and network", "App frameworks"  # Django, Spring, Node.js and the like


def main(labs: Path, verdicts: Path) -> None:
    root = Path(__file__).parent.parent
    progress = json.loads((labs / "data/inventory/progress.json").read_text())
    settings = yaml.safe_load((labs / "collection/public/settings.yaml").read_text())
    copies = set(settings["others"])

    level: dict[tuple[str, str], int] = {}
    for rule in json.loads((root / "public/sigma-rules-index.json").read_text()):
        if rule.get("source") in (None, "sigmahq") and rule.get("level") in LEVELS:
            level["sigmahq", rule["title"]] = LEVELS.index(rule["level"])
    files: dict[str, dict] = {}
    titles: dict[str, str] = {}
    for path in sorted((labs / "rules").rglob("*.yml")):
        name = str(path.relative_to(labs))
        docs = [d for d in yaml.safe_load_all(path.read_text()) if d]
        files[name] = {"product": product(*path.relative_to(labs / "rules").parts[:2]), "fixed": name in copies}
        for doc in docs:
            titles[doc["title"]] = name
            level["labs", doc["title"]] = LEVELS.index(doc.get("level", "informational"))

    unknown = {(title, s) for title, s, _ in progress["rules"] if (s, title) not in level}
    print("rules without a level, left out:", sorted(unknown), file=sys.stderr)

    tactics = progress["tactics"]
    of_technique = {k: v[1] for k, v in progress["techniques"].items()}
    open_work = json.loads((verdicts / "pending.json").read_text())
    waiting = {tuple(w) for w in open_work["waiting"]}  # test and platform, as platforms share ids
    tests: Counter = Counter()
    by_tactic = {floor: {t: Counter() for t in tactics} for floor in FLOORS}
    evidence: dict[str, dict[str, list[int]]] = {floor: {} for floor in FLOORS}
    for id_, _, platform, state, _, _, quiet, noisy, _ in progress["tests"]:
        technique, number = id_.rsplit("-", 1)
        source = "labs" if int(number) >= OWN else "atomic"
        where = progress["platforms"][platform][0]
        where = where if where in ("windows", "linux", "macos") else "other"
        matched = {tuple(progress["rules"][n][:2]) for n in quiet + noisy} - {(t, s) for t, s in unknown}
        outcomes = []
        for floor, least in FLOORS.items():
            hits = [(s, title) for title, s in matched if level[s, title] >= least]
            sources = {s for s, _ in hits}
            outcome = "both" if len(sources) == 2 else (sources.pop() if sources else "none")
            outcomes.append(outcome)
            if state == "recorded":
                for t in of_technique.get(technique, []):
                    by_tactic[floor][t][outcome] += 1
            alone = not any(s == "sigmahq" for s, _ in hits)
            # A Labs rule counts with its own level out of the way: the floor asks what SigmaHQ had for the same test
            for title, s in matched:
                if s == "labs" and title in titles:
                    evidence[floor].setdefault(titles[title], [0, 0])[alone] += 1
        kept = {"recorded": "recorded", "aside": "aside"}.get(state, "waiting" if (id_, platform) in waiting else "missing")
        tests[source, where, kept, *(outcomes if kept == "recorded" else ["", "", ""])] += 1

    # Open pull requests count as done. Nobody knows yet whose rules match a test that has not run.
    tests["labs", "windows", "waiting", "", "", ""] += open_work["new_tests"]

    def verdicts_of(name: str) -> list[dict]:
        return json.loads((verdicts / name).read_text())

    sets: Counter = Counter()
    for v in verdicts_of("verdicts.json") + verdicts_of("verdicts-recorded.json"):
        sets["labs", v["verdict"], *files[v["path"]]["product"]] += 1
    for v in open_work["rules"]:
        sets["labs", v["verdict"], *product(*Path(v["path"]).parts[1:3])] += 1
    overlapped = set(open_work["overlapped"])
    for v in verdicts_of("verdicts-sigmahq.json"):
        sets["sigmahq", "part" if v["path"] in overlapped else v["verdict"], *product(v["product"], v["log"])] += 1

    faults = yaml.safe_load((labs / "data/research/sigmahq-faults/faults.yaml").read_text())
    fixed: Counter = Counter()
    kinds: Counter = Counter()
    gains = [0, 0]
    example = None
    for fault in faults:
        if not fault.get("corrected") or fault["state"] == "dropped":
            continue
        doc = next(yaml.safe_load_all((labs / "data/research/sigmahq-faults" / fault["corrected"]).read_text()))
        shown = "proven" if fault["state"] == "with evidence" else "unproven"
        fixed[shown, product(doc["logsource"].get("product"), doc["logsource"].get("category") or doc["logsource"].get("service"))[0]] += 1
        kinds[fault.get("kind", "other"), shown] += 1
        runs = fault.get("attack_recordings")
        if runs:
            gains[0] += runs["as_written"] == 0 and runs["corrected"] > 0
            gains[1] += runs["corrected"] > runs["as_written"]
        if fault["id"].startswith(EXAMPLE):
            example = {k: fault.get(k) for k in ("title", "id", "rule", "level", "why", "diff", "attack_recordings", "evidence")}
    for name in copies:
        fixed["proven" if name in evidence["any"] else "unproven", files[name]["product"][0]] += 1

    out = {
        "tests": [[*k, n] for k, n in sorted(tests.items())],
        "tactics": {f: [[t, c["sigmahq"], c["both"], c["labs"], c["none"]] for t, c in by.items() if c] for f, by in by_tactic.items()},
        "open": {"rules": len(open_work["rules"]), "tests": len(waiting) + open_work["new_tests"]},
        "sets": [[*k, n] for k, n in sorted(sets.items())],
        "fixed": [[*k, n] for k, n in sorted(fixed.items())],
        "kinds": [[*k, n] for k, n in sorted(kinds.items())],
    }
    (root / "src/docs/labs-overlap.json").write_text(json.dumps(out, separators=(",", ":")) + "\n")
    print(json.dumps({"gains": gains, "example": example}, default=str, indent=1), file=sys.stderr)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
