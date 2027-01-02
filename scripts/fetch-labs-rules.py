#!/usr/bin/env python3
"""Builds Labs' public copy at a pinned commit and copies its rules to public/labs-rules.

The private Labs repository decides what may be published: `labs public build` drops
unreleased rules, scans the copy and runs its checks. Only then are the rules copied.
Run from this repository's root, or let the prepare action do it in CI:

    python3 scripts/fetch-labs-rules.py [--from <labs public build output>]

Without --from it clones northsh/labs-private via SSH. CI supplies a read-only deploy
key as LABS_DEPLOY_KEY.
"""

from __future__ import annotations

import argparse
import base64
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "public/labs-rules"
REPO = "git@github.com:northsh/labs-private.git"
REF = "6166b33805ed809c8291091aaea833bd25ba447d"


def run(*cmd: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def clone_labs(dest: Path) -> None:
    env = os.environ.copy()
    key = env.get("LABS_DEPLOY_KEY")
    if key:
        if "BEGIN" not in key:
            key = base64.b64decode(key).decode()
        key_file = dest.parent / "labs_deploy_key"
        key_file.write_bytes(key.encode().rstrip(b"\n") + b"\n")
        key_file.chmod(0o600)
        env["GIT_SSH_COMMAND"] = f"ssh -i {key_file} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
    run("git", "init", "-q", str(dest))
    run("git", "-C", str(dest), "remote", "add", "origin", REPO)
    run("git", "-C", str(dest), "fetch", "--depth", "1", "origin", REF, env=env)
    run("git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD")


def copy_rules(built: Path) -> int:
    rules = built / "rules"
    if not rules.is_dir():
        sys.exit(f"No rules folder in {built}")
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(rules, OUT)
    shutil.copy2(built / "LICENSE", OUT / "LICENSE")
    shutil.copy2(built / "site/fired.json", OUT / "fired.json")
    return len(list(rules.rglob("*.yml")))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--from", dest="built", type=Path, help="Existing labs public build output")
    args = parser.parse_args()
    if args.built:
        count = copy_rules(args.built.resolve())
        print(f"{count} Labs rules in public/labs-rules")
        return
    with tempfile.TemporaryDirectory(prefix="labs-rules-") as tmp:
        root = Path(tmp)
        labs = root / "labs"
        clone_labs(labs)
        run("uv", "run", "--frozen", "labs", "inventory", "sync", cwd=labs)
        built = root / "public"
        run("uv", "run", "--frozen", "labs", "public", "build", "--out", str(built), cwd=labs)
        count = copy_rules(built)
    print(f"{count} Labs rules in public/labs-rules from {REF[:12]}")


if __name__ == "__main__":
    main()
