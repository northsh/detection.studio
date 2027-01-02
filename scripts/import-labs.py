"""Copies what Labs may publish into public/labs and public/labs-rules, from the output of `labs public build`.

That build runs in the private Labs repository. It decides what goes out, gives real names made-up ones and stops when
its scanner finds something, so this script changes nothing. Run from this repository's root:

    uv run --project ../labs labs public build --out ../labs-public
    python3 scripts/import-labs.py ../labs-public

Never edit either folder by hand.
"""

import shutil
import sys
from pathlib import Path

SITE = ["index.json", "setups.json"]


def main(copy: Path) -> None:
    labs, rules = Path("public/labs"), Path("public/labs-rules")
    source = copy / "site"
    wanted = [source / name for name in SITE] + [source / "techniques", source / "fired.json", copy / "rules"]
    if missing := [str(path) for path in wanted if not path.exists()]:
        sys.exit(f"Not a public copy of Labs, no {', '.join(missing)}")
    for name in SITE:
        shutil.copy(source / name, labs / name)
    shutil.rmtree(labs / "techniques")
    shutil.copytree(source / "techniques", labs / "techniques")
    for old in rules.iterdir():
        if old.is_dir():
            shutil.rmtree(old)
    shutil.copytree(copy / "rules", rules, dirs_exist_ok=True)
    shutil.copy(copy / "LICENSE", rules / "LICENSE")
    shutil.copy(source / "fired.json", rules / "fired.json")
    print(f"{len(list((labs / 'techniques').iterdir()))} techniques, {len(list(rules.rglob('*.yml')))} rules")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
