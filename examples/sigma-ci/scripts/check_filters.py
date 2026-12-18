import pathlib, sys, yaml

ids = set()
for path in pathlib.Path("rules").rglob("*.yml"):
    for doc in yaml.safe_load_all(path.read_text()):
        if doc and "id" in doc:
            ids.add(doc["id"])

missing = []
for path in pathlib.Path("filters").rglob("*.yml"):
    for doc in yaml.safe_load_all(path.read_text()):
        for ref in (doc or {}).get("filter", {}).get("rules", []):
            if ref not in ids:
                missing.append(f"{path}: {ref}")

if missing:
    print("Filters reference rules that do not exist:", *missing, sep="\n  ")
    sys.exit(1)
