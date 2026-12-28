"""Print a docs page as its headings and the first sentence of every paragraph.

Usage: python3 scripts/docs-outline.py src/docs/pages/splunk/index.md [more pages]
"""

import re
import sys


def outline(text):
    text = re.sub(r"\A---.*?\n---\n", "", text, flags=re.S)
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"^```(\S*)[^\n]*\n.*?^```", r"\n\n[\1 block]\n\n", text, flags=re.S | re.M)
    text = re.sub(r"^<[A-Z]\w*.*?/>$", "\n\n[diagram]\n\n", text, flags=re.S | re.M)
    for part in re.split(r"\n\s*\n", text.split("\n## References")[0]):
        part = part.strip()
        if part.startswith("#"):
            yield "\n" + part
        elif part.startswith("|"):
            yield "  [table]"
        elif part.startswith("["):
            if part.endswith(" block]") or part == "[diagram]":
                yield "  " + part
            else:
                yield "  " + first(part)
        elif part:
            yield "  " + first(part)


def first(part):
    part = re.sub(r"\]\([^)]*\)", "]", part.replace("\n> ", " ").replace("\n", " "))
    sentence = re.split(r"(?<=[.!?])\s+(?=[A-Z`\[])", part)[0]
    return f"{sentence} ({len(sentence.split())})"


for path in sys.argv[1:]:
    print(f"=== {path}")
    with open(path, encoding="utf-8") as page:
        print("\n".join(outline(page.read())))
