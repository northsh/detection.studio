"""Copies Labs' own Sigma rules into public/labs-rules, from a checkout of the private northsh/labs repository.

CI cannot read that repository, so its rules are committed here. Run from this repository's root, with the labs
checkout's own environment:

    uv run --project ../labs python scripts/import-labs-rules.py --labs ../labs

What goes out is what labs' own public copy holds (collection/public/settings.yaml lists rules/**/*.yml), after its
scanner read every file. Statements about what a SigmaHQ rule misses stay private until the owner decides how to report
them, so GAPS takes them out. A description that names SigmaHQ and stands in neither list stops the import: read it,
then add it to one of them. Never edit public/labs-rules by hand.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

import yaml

# Fingerprints (`print_of`) of the sentences that say what a SigmaHQ rule misses. This repository is public, so the
# sentences themselves must not stand here either
GAPS = {
    "4771105c2ad2f6b4",
    "b8b661a51e11c672",
    "c04698a9a42bbb9d",
    "dd9bc942e7e0a572",
    "f6b7f79c42347620",
}
# These say that SigmaHQ covers something, which is no gap
COVERED = {
    "linux/process_creation/kernel_module_loaded_by_hand_with_modprobe_linux.yml",
    "linux/process_creation/set_id_bit_added_in_combined_or_octal_mode_using_chmod_linux.yml",
    "windows/file_event/python_startup_hook_file_written_by_another_program.yml",
    "windows/raw_access_thread/raw_disk_access_by_windows_program_run_as_user.yml",
    "windows/security/member_added_to_privileged_domain_group.yml",
}


def print_of(sentence: str) -> str:
    return hashlib.sha256(" ".join(sentence.split()).encode()).hexdigest()[:16]


def without_gaps(text: str, used: set[str]) -> str:
    """The rule without those sentences of its description, however its lines are folded."""
    rule = yaml.safe_load(text)
    for sentence in re.split(r"(?<=\.)\s+(?=[A-Z])", rule["description"].strip()):
        if print_of(sentence) not in GAPS:
            continue
        used.add(print_of(sentence))
        text, n = re.subn(r"\s+" + r"\s+".join(re.escape(word) for word in sentence.split()), "", text)
        if n != 1 or {**rule, "description": ""} != {**yaml.safe_load(text), "description": ""}:
            sys.exit(f"{rule['title']}: the sentence was not taken out cleanly")
    return text


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labs", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("public/labs-rules"))
    args = parser.parse_args()
    labs = args.labs.resolve()
    sys.path[:0] = [str(labs), str(labs / "lib")]
    from collection.public.build import Copy, private_values
    from collection.public.scan import named, scan

    settings = yaml.safe_load((labs / "collection/public/settings.yaml").read_text())
    copy = Copy(labs, settings)
    rules = {name: text for name, text in copy.files.items() if re.fullmatch(r"rules/.+\.yml", name)}
    problems, used = [], set()
    for name in rules:
        short = name.removeprefix("rules/")
        rules[name] = without_gaps(rules[name], used)
        if short not in COVERED and re.search(r"sigma\s*hq", rules[name], re.I):
            problems.append(f"{name}: names SigmaHQ, and nobody read that statement yet")

    problems += [f"{gone}: no rule has this sentence any more, so read what took its place" for gone in sorted(GAPS - used)]

    never = copy.aside["any"] | private_values(labs, copy.private, settings["keep"]) | {settings["key"]}
    found, _ = scan(rules, never, settings["exceptions"])
    problems += [f"{name}: {kind}, {n} times" for (kind, name), n in sorted(found.items())]
    aside = set().union(*copy.aside.values())
    problems += [f"{name}: a test set aside" for name, text in rules.items() if named(text, aside)]
    if problems:
        sys.exit("\n".join(problems))

    # Whether a rule fired on an attack that Labs recorded. A yes or no for each, without the events
    fired = set()
    for path in (labs / "labs/expectations/recorded").rglob("*.yaml"):
        doc = yaml.load(path.read_text(encoding="utf-8"), yaml.CSafeLoader)
        source, _, rule = doc["rule"]["path"].partition(":")
        if source == "labs" and rule in rules and any(c["kind"] == "positive" for c in doc["cases"]):
            fired.add(rule.removeprefix("rules/"))

    shutil.rmtree(args.out, ignore_errors=True)
    for name, text in rules.items():
        path = args.out / name.removeprefix("rules/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    shutil.copy(labs / "LICENSE", args.out / "LICENSE")
    (args.out / "fired.json").write_text(json.dumps(sorted(fired), indent=0) + "\n", encoding="utf-8")
    print(f"{len(rules)} rules, {len(fired)} of them fired on a recording")


if __name__ == "__main__":
    main()
