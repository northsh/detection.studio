"""Copies Labs' own Sigma rules into public/labs-rules, from a checkout of the private northsh/labs repository.

CI cannot read that repository, so its rules are committed here. Run from this repository's root, with the labs
checkout's own environment:

    uv run --project ../labs python scripts/import-labs-rules.py --labs ../labs

What goes out is what labs' own public copy holds (collection/public/settings.yaml lists rules/**/*.yml), after its
scanner read every file. Statements about what a SigmaHQ rule misses stay private until the owner decides how to report
them, so GAPS takes them out. A rule stays out, and is printed, while it names SigmaHQ in words that nobody read, or while its
sentence in GAPS has changed: read it, then add it to a list. A find of the scanner stops the import. Never edit
public/labs-rules by hand.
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

# Fingerprints (`print_of`) of the sentences that say what a SigmaHQ rule misses, and the rule each stands in. This repository is public, so the
# sentences themselves must not stand here either
GAPS = {
    "4771105c2ad2f6b4": "windows/registry_event/boot_tracing_session_set_up_or_weakened_in_registry.yml",
    "b8b661a51e11c672": "windows/process_creation/file_without_program_ending_run_with_mailbox_archive_or_password.yml",
    "c04698a9a42bbb9d": "windows/process_creation/server_or_system_process_name_run_from_another_folder.yml",
    "dd9bc942e7e0a572": "linux/process_creation/job_service_or_start_file_locked_with_file_attribute_linux.yml",
    "f6b7f79c42347620": "windows/process_creation/program_in_user_writable_folder_started_through_wmi_task_or_com.yml",
}
# These say that SigmaHQ covers something, which is no gap
COVERED = {
    "linux/process_creation/kernel_module_loaded_by_hand_with_modprobe_linux.yml",
    "linux/process_creation/set_id_bit_added_in_combined_or_octal_mode_using_chmod_linux.yml",
    "windows/file_event/python_startup_hook_file_written_by_another_program.yml",
    "windows/raw_access_thread/raw_disk_access_by_windows_program_run_as_user.yml",
    "windows/security/member_added_to_privileged_domain_group.yml",
    "windows/registry_set/load_position_of_file_system_filter_changed_by_hand.yml",  # an address among its references
}
# Copies of rules by others under the Detection Rule License. They stay out while the rule browser says of every rule
# from Labs that it is MIT and by an AI assistant
OTHERS = {
    "kubernetes/audit/command_run_in_pod_through_kubectl_exec_kubernetes.yml",
    "kubernetes/audit/new_service_account_created_kubernetes.yml",
}


def print_of(sentence: str) -> str:
    return hashlib.sha256(" ".join(sentence.split()).encode()).hexdigest()[:16]


def unread(name: str, text: str) -> bool:
    """Whether the rule names SigmaHQ in words that stand in neither list."""
    return name.removeprefix("rules/") not in COVERED and bool(re.search(r"sigma\s*hq", text, re.I))


def without_gaps(text: str) -> str:
    """The rule without those sentences of its description, however its lines are folded. A file can hold a rule and
    the correlation that counts it."""
    rules = list(yaml.safe_load_all(text))
    rest = [{**rule, "description": ""} for rule in rules]
    for sentence in [s for r in rules for s in re.split(r"(?<=\.)\s+(?=[A-Z])", r["description"].strip())]:
        if print_of(sentence) not in GAPS:
            continue
        text, n = re.subn(r"\s+" + r"\s+".join(re.escape(word) for word in sentence.split()), "", text)
        if n != 1 or rest != [{**rule, "description": ""} for rule in yaml.safe_load_all(text)]:
            sys.exit(f"{rules[0]['title']}: the sentence was not taken out cleanly")
    return text


def released(name: str, text: str) -> tuple[str | None, str]:
    """The rule as it may go out, or None and why it stays."""
    short = name.removeprefix("rules/")
    if short in OTHERS:
        return None, ""
    sentences = [s for r in yaml.safe_load_all(text) for s in re.split(r"(?<=\.)\s+(?=[A-Z])", r["description"].strip())]
    if {p for p, where in GAPS.items() if where == short} - {print_of(s) for s in sentences}:
        return None, "its sentence in GAPS has changed, so read what took its place"
    text = without_gaps(text)
    if unread(name, text):
        return None, "names SigmaHQ, and nobody read that statement yet"
    return text, ""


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
    problems, held = [], {}
    for name in list(rules):
        text, why = released(name, rules.pop(name))
        if text is not None:
            rules[name] = text
        elif why:
            held[name] = why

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
    for name, why in sorted(held.items()):
        print(f"left out: {name}: {why}")
    print(f"{len(rules)} rules, {len(fired)} of them fired on a recording")


if __name__ == "__main__":
    main()
