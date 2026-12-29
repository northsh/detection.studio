"""Builds public/labs from a checkout of the private northsh/labs repository.

CI cannot read that repository, so its output is committed. Run from this repository's root, with the labs checkout's
own environment (it holds PyYAML and the code that cleans the recordings):

    uv run --project ../labs python scripts/import-labs.py --labs ../labs --atomics ../atomic-red-team

--labs     a checkout after `labs inventory sync`, for the pinned SigmaHQ rules' titles and levels
--atomics  Atomic Red Team at the commit the recordings used (ATOMICS below)
--clips    only for a new film or new captions: the mp4 and json files of the `recordings` branch, `video/windows/<system>/`, fetched from Git LFS

What goes out is what labs' own public copy would hold (collection/public): changed names, no test set aside, no log
that may not be copied. Labs' own attacks stay out, and so does every statement about a rule that did not fire.
The scanner of that copy then reads every file written here, and one find stops the import.

Clips are not scanned. Watch each new one for addresses and names (the 24 of 2026-12-25 show 127.0.0.1 and the built-in
accounts), then add it to labs-clips.json, with one caption for every moment the import finds. No other clip goes out.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml

ATOMICS = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
OWN = 1001  # the first number of Labs' own tests
LEVELS = ["informational", "low", "medium", "high", "critical"]
# Labs' own rules go out in the words that scripts/import-labs-rules.py lets out
_spec = importlib.util.spec_from_file_location("import_labs_rules", Path(__file__).with_name("import-labs-rules.py"))
own_rules = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(own_rules)
TEST = re.compile(r"T\d{4}(?:\.\d{3})?-\d+")
LONGEST = 1500  # characters of one field; the page says when a value is cut


def number(test: str) -> int:
    return int(test.rsplit("-", 1)[1])


def order(test: str) -> tuple:
    technique, n = test.rsplit("-", 1)
    return technique, int(n)


def when(event: dict) -> float | None:
    """Seconds since 1970, from whichever time the log has."""
    value = event.get("TimeCreated") or event.get("timestamp") or event.get("time")
    if isinstance(value, (int, float)):
        return float(value) if 1.7e9 < value < 2e9 else None
    if not isinstance(value, str):
        return None
    match = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?", value)
    if not match:
        return None
    base = datetime.fromisoformat(match[1]).replace(tzinfo=timezone.utc).timestamp()
    return base + float(match[2] or 0)


def cut(event: dict) -> tuple[dict, list[str]]:
    short, names = {}, []
    for name, value in event.items():
        if isinstance(value, str) and len(value) > LONGEST:
            value, _ = value[:LONGEST], names.append(name)
        short[name] = value
    return short, names


def filled(text: str, arguments: dict, technique: str) -> str:
    """A test's command with its default arguments, the way Atomic Red Team documents it."""
    for name, argument in (arguments or {}).items():
        text = text.replace("#{" + name + "}", str(argument.get("default", "")))
    return text.strip()


def read_atomics(root: Path) -> dict[str, dict]:
    tests = {}
    for path in root.glob("atomics/T*/T*.yaml"):
        doc = yaml.load(path.read_text(encoding="utf-8"), yaml.CSafeLoader)
        for n, test in enumerate(doc["atomic_tests"], 1):
            run, arguments = test["executor"], test.get("input_arguments")
            tests[f"{doc['attack_technique']}-{n}"] = {
                "name": test["name"].strip(),
                "guid": test["auto_generated_guid"],
                "description": test.get("description", "").strip(),
                "platforms": test["supported_platforms"],
                "shell": run["name"],
                "admin": bool(run.get("elevation_required")),
                "command": filled(run.get("command") or run.get("steps") or "", arguments, doc["attack_technique"]),
            }
    return tests


def moments(clip: Path) -> tuple[list[dict], list[list[float]]]:
    """When a window opened or closed (more than 1.2% of the screen changed), and the stretches of 6 seconds or more
    in which nothing but the clock and the cursor moved."""
    import numpy as np  # not in labs' environment: `uv run --with numpy`

    w, h, fps = 256, 192, 5
    raw = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", clip, "-vf", f"fps={fps},scale={w}:{h},format=gray", "-f", "rawvideo", "-"],
        capture_output=True, check=True,
    ).stdout  # fmt: skip
    frames = np.frombuffer(raw, np.uint8).reshape(-1, h, w).astype(int)
    share = (np.abs(np.diff(frames, axis=0)) > 18).mean(axis=(1, 2))
    out, last = [], -9
    idle, still = [], 0
    for i, value in enumerate([*share, 1]):
        if value > 0.0008:
            if i - still >= 6 * fps:
                idle.append([round((still + 1) / fps, 1), round(i / fps, 1)])
            still = i + 1
    for i, value in enumerate(share):
        if value > 0.012:
            if i - last > 4:
                out.append({"at": round((i + 1) / fps, 1), "share": float(value)})
            last = i
    return out, idle


def read_old(out: Path) -> dict[str, dict]:
    """The tests of the last import."""
    pages = [json.loads(path.read_text(encoding="utf-8")) for path in (out / "techniques").glob("*.json")]
    return {test: entry for page in pages for test, entry in page["tests"].items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labs", type=Path, required=True)
    parser.add_argument("--atomics", type=Path, required=True)
    parser.add_argument("--clips", type=Path)
    parser.add_argument("--out", type=Path, default=Path("public/labs"))
    args = parser.parse_args()
    labs = args.labs.resolve()
    sys.path[:0] = [str(labs), str(labs / "lib")]
    from collection.public.build import Copy, private_values
    from collection.public.scan import named, scan

    settings = yaml.safe_load((labs / "collection/public/settings.yaml").read_text())
    copy = Copy(labs, settings)
    sigma = yaml.safe_load(copy.files["data/inventory/sigma.lock"])["commit"]
    atomics = read_atomics(args.atomics)
    names = json.loads((labs / "data/inventory/progress.json").read_text())["techniques"]
    logs = {f: t.splitlines() for f, t in copy.files.items() if f.startswith("data/fixtures/recorded/")}

    runs = {}
    for path in (labs / "data/evidence/matrix").glob("*/*.json"):
        doc = json.loads(path.read_text())
        for test, result in doc["tests"].items():
            runs[test, doc["run"]] = {"system": doc["system"], "logging": doc["telemetry"], "counts": result["events"]}

    # Runs with no evidence file: their system from the lists of recordings
    systems = {}
    for path in sorted((labs / "data/research/baselines").glob("*/recordings.json")):
        for item in json.loads(path.read_text()):
            text = item["operating_system"].lower()
            match = re.search(r"windows server \d+|windows 1\d|ubuntu \d+\.\d+|debian[a-z/ ]*\d+", text)
            if match:
                system = re.sub(r"[^a-z\d.]+", "-", match[0].replace("gnu/linux", ""))
                systems[item["run"]] = {"system": system, "logging": item["telemetry"]}

    # Every recorded check: which rule matched which events, and during which tests
    found: dict[str, dict[str, dict]] = {}
    rules: dict[str, dict] = {}
    held: set[str] = set()
    for name, text in copy.files.items():
        if not name.startswith("labs/expectations/recorded/"):
            continue
        doc = yaml.load(text, yaml.CSafeLoader)
        tests = TEST.findall(doc["description"].rsplit("recorded", 1)[1])
        hits = [c for c in doc["cases"] if c["kind"] == "positive"]
        if not tests or not hits:
            continue
        source, path = doc["rule"]["path"].split(":", 1)
        platform = doc["profile"].removeprefix("labs-collection-")
        rid = doc["rule"]["id"]
        if rid in held:
            continue
        if rid not in rules:
            body = copy.files[path] if source == "labs" else (labs / ".cache/sigma" / path).read_text(encoding="utf-8")
            if source == "labs":
                body, _ = own_rules.released(path, body)
                if body is None:  # import-labs-rules.py says why
                    held.add(rid)
                    continue
            parts = list(yaml.load_all(body, yaml.CSafeLoader))
            log = next(part["logsource"] for part in parts if "logsource" in part)
            # A correlation raises the alert, and the rule it counts reads the log
            rule = next((part for part in parts if "correlation" in part), parts[0])
            rules[rid] = {
                "title": rule["title"],
                "level": rule.get("level", "medium"),
                "source": source,
                "path": path,
                "log": log.get("category") or log.get("service") or log.get("product"),
            } | ({"yaml": body} if source == "labs" else {})
        fixture = "data/" + hits[0]["fixture"].removeprefix("labs:")
        run = re.match(r".*?-[0-9a-f]{8}|.*", Path(fixture).stem)[0]
        events = [json.loads(logs[fixture][i]) for i in hits[0]["events"]]
        for test in tests:
            if number(test) >= OWN or test not in atomics:
                continue
            hit = {"run": run, "tests": tests, "events": events, "platform": platform}
            known = found.setdefault(test, {}).get(rid)
            # The recording that fewest tests share, for it says most about this one
            if known is None or len(tests) < len(known["tests"]):
                found[test][rid] = hit

    captions = json.loads(Path(__file__).with_name("labs-clips.json").read_text())
    clips = {}
    old = read_old(args.out)
    former = {f"techniques/{path.name}": path.read_text(encoding="utf-8") for path in (args.out / "techniques").glob("*.json")}
    for test, texts in captions.items():
        entry = old.get(test, {})
        if [m["text"] for m in entry.get("clip", {}).get("moments", [])] == texts:
            # The captions belong to the film somebody watched, so a newer one of the same test does not replace it
            meta = {"platform": entry["platform"], "known": entry["clip"]}
        elif args.clips:
            meta = json.loads((args.clips / f"{test}.json").read_text())
        else:
            sys.exit(f"{test} has a new film or new captions: say where the films are with --clips")
        if test.lower() in copy.aside.get(meta["platform"], set()):
            continue
        clips[test] = meta

    kept = {f"{test}{end}" for test, meta in clips.items() if "known" in meta for end in (".mp4", ".webp", "-small.webp")}
    shutil.rmtree(args.out / "techniques", ignore_errors=True)
    (args.out / "techniques").mkdir(parents=True)
    (args.out / "clips").mkdir(exist_ok=True)
    for path in (args.out / "clips").iterdir():
        if path.name not in kept:
            path.unlink()
    written: dict[str, str] = {}
    index, techniques = [], {}
    for test in sorted(set(found) | set(clips), key=order):
        technique = test.rsplit("-", 1)[0]
        atomic, hits, clip = atomics[test], found.get(test, {}), clips.get(test)
        title, tactics = names.get(technique, [technique, []])
        page = techniques.setdefault(technique, {"id": technique, "name": title, "tactics": tactics, "tests": {}, "rules": {}, "events": []})
        used = Counter(h["run"] for h in hits.values())
        described = [runs.get((test, r)) or systems.get(r) for r, _ in used.most_common()]
        run = next((d for d in described if d and "counts" in d), next(filter(None, described), {}))
        platform = clip["platform"] if clip else next(iter(hits.values()))["platform"]
        entry = {k: atomic[k] for k in ("name", "guid", "description", "shell", "admin", "command")}
        entry |= {"platform": platform} | run | {"rules": []}
        for rid, hit in hits.items():
            smallest = min(hit["events"], key=lambda e: len(json.dumps(e)))
            event, short = cut(smallest)
            at = [round(t, 3) for t in map(when, hit["events"]) if t]
            others = [t for t in hit["tests"] if t != test and number(t) < OWN]
            page["rules"][rid] = rules[rid]
            text = json.dumps(event, sort_keys=True)
            seen = next((i for i, e in enumerate(page["events"]) if json.dumps(e, sort_keys=True) == text), None)
            if seen is None:
                seen = len(page["events"])
                page["events"].append(event)
            row = {"id": rid, "event": seen, "matches": len(hit["events"]), "at": sorted(at)}
            row |= {"cut": short} if short else {}
            row |= {"shared": others} if others else {}
            row |= {"own": True} if any(number(t) >= OWN for t in hit["tests"]) else {}
            entry["rules"].append(row)
        entry["rules"].sort(key=lambda r: (len(r.get("shared", [])) > 0, -LEVELS.index(rules[r["id"]]["level"]), rules[r["id"]]["title"]))
        line = {"id": test, "name": atomic["name"], "platform": platform, "system": run.get("system"), "tactics": tactics,
                "events": sum(run["counts"].values()) if "counts" in run else None, "rules": len(hits),
                "level": max((rules[r]["level"] for r in hits), key=LEVELS.index, default=None)}  # fmt: skip
        if clip and "known" in clip:
            entry["clip"] = clip["known"]
            line["seconds"] = clip["known"]["seconds"]
        elif clip:
            source = args.clips / f"{test}.mp4"
            marks, idle = moments(source)
            if len(marks) != len(captions[test]):
                sys.exit(f"{test}: {len(captions[test])} captions for {[m['at'] for m in marks]}")
            seconds = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", source],
                                           capture_output=True, text=True, check=True).stdout)  # fmt: skip
            shutil.copy(source, args.out / "clips" / f"{test}.mp4")
            # The poster is the busiest screen: the last frame before the test's window closes
            full = [m["at"] for m in marks if m["share"] > 0.4 and m["at"] > 4]
            poster = max(0, (full[0] if full else seconds) - 0.4)
            for size, name in ((640, f"{test}.webp"), (160, f"{test}-small.webp")):
                subprocess.run(["ffmpeg", "-v", "error", "-y", "-ss", str(poster), "-i", source, "-frames:v", "1", "-vf",
                                f"scale={size}:-1", "-quality", "80", args.out / "clips" / name], check=True)  # fmt: skip
            entry["clip"] = {"seconds": round(seconds, 1), "system": clip["system"], "command": clip["command"].strip(),
                             "exit": clip["exit_code"], "idle": idle,
                             "moments": [{"at": m["at"], "text": c} for m, c in zip(marks, captions[test], strict=True)]}  # fmt: skip
            line["seconds"] = round(seconds, 1)
        page["tests"][test] = entry
        index.append({k: v for k, v in line.items() if v is not None})

    dump = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"  # noqa: E731
    for technique, page in techniques.items():
        written[f"techniques/{technique}.json"] = dump(page)
    listing = {"sigma": sigma, "atomics": ATOMICS, "imported": None,
               "techniques": {t: p["name"] for t, p in techniques.items()}, "tests": index}  # fmt: skip
    before = args.out / "index.json"
    last = json.loads(before.read_text(encoding="utf-8")) if before.exists() else {}
    # The date moves with the data, so a run that finds nothing new changes no file
    same = former == written and listing == last | {"imported": None}
    listing["imported"] = last["imported"] if same else datetime.now(timezone.utc).date().isoformat()
    written["index.json"] = dump(listing)

    never = copy.aside["any"] | private_values(labs, copy.private, settings["keep"]) | {settings["key"]}
    checked = {}
    for name, text in written.items():
        page = json.loads(text)
        for entry in page["tests"].values() if name != "index.json" else []:
            # Atomic Red Team's own words are public already, with the example addresses in them
            for key in ("name", "description", "command"):
                entry.pop(key)
        for rule in page.get("rules", {}).values():
            if "yaml" in rule:
                checked[rule["path"]] = rule.pop("yaml")  # by its path, which the exceptions name
        checked[name] = dump(page)
    problems, _ = scan(checked, never, settings["exceptions"])
    aside = set().union(*copy.aside.values()) - {t["id"].lower() for t in index}
    for name, text in written.items():
        if named(text, aside):
            problems["test set aside", name] += 1
    if problems:
        shutil.rmtree(args.out)
        sys.exit("\n".join(f"{kind}: {n} in {name}" for (kind, name), n in sorted(problems.items())))
    for name, text in written.items():
        (args.out / name).write_text(text, encoding="utf-8")
    print(f"{len(index)} tests, {len(techniques)} techniques, {len(rules)} rules, {len(clips)} clips, "
          f"{sum(len(t.encode()) for t in written.values()) / 1e6:.1f} MB of JSON")  # fmt: skip


if __name__ == "__main__":
    main()
