#!/usr/bin/env python3
"""Writes THIRD-PARTY-NOTICES.txt: the licences of everything inside the Linux and Windows programs.

With --check, writes nothing and fails when the file is out of date. `sharkhook licenses` prints the file.
"""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD-PARTY-NOTICES.txt"
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-gnu")


def cargo(*args):
    return subprocess.run(("cargo", *args), cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


# The libraries linked into either program: not build tools, not tests.
linked = set()
for target in TARGETS:
    tree = cargo("tree", "--locked", "-e", "normal,no-proc-macro", "--target", target, "--prefix", "none", "-f", "{p}")
    linked |= {(words[0], words[1].lstrip("v")) for words in map(str.split, tree.splitlines()) if words}

packages = [
    p for p in json.loads(cargo("metadata", "--locked", "--format-version", "1"))["packages"]
    if (p["name"], p["version"]) in linked and p["name"] != "sharkhook"
]

texts = {}  # the same words, whatever the line breaks -> (text, who it is from)


def add(text, who):
    text = "\n".join(line.rstrip() for line in text.strip().splitlines())
    texts.setdefault(" ".join(text.split()), (text, []))[1].append(who)


listed, apache, bare = [], None, []
for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
    name = f'{p["name"]} {p["version"]}'
    licence = p["license"] or "see its text"
    listed.append(f"  {name}: {licence}")
    folder = pathlib.Path(p["manifest_path"]).parent
    files = sorted(f for f in folder.iterdir()
                   if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")))
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        add(text, name)
        if "Apache License" in text and "TERMS AND CONDITIONS" in text:
            apache = apache or text
    if not files:
        bare.append((name, licence, p))

for name, licence, p in bare:
    if "Apache-2.0" in licence:  # dual licensed, and we take this side
        add(apache, name)
    elif licence == "BSL-1.0":
        continue  # asks for nothing when only the built program is given away
    else:
        # Libraries from one repository share a licence file that only some of them ship.
        near = [q for q in packages if q["repository"] == p["repository"] and q is not p]
        found = [f for q in near for f in pathlib.Path(q["manifest_path"]).parent.glob("LICENSE*")]
        if not found:
            sys.exit(f"no licence text for {name} ({licence}): add one to scripts/notices.py")
        add(found[0].read_text(encoding="utf-8", errors="replace"), name)

std = "The Rust standard library: MIT OR Apache-2.0, copyright The Rust Project contributors"
add((ROOT / "LICENSE").read_text(), "SharkHook")
add(apache, "the Rust standard library")
add((ROOT / "assets" / "mingw-w64.txt").read_text(encoding="utf-8"), "the mingw-w64 runtime (Windows program only)")
for font, who in (("ui-OFL", "Atkinson Hyperlegible Next"), ("mono-OFL", "Atkinson Hyperlegible Mono"),
                  ("icons-MIT", "Phosphor icons")):
    add((ROOT / "assets" / "fonts" / f"{font}.txt").read_text(encoding="utf-8", errors="replace"), who)

out = [
    "SharkHook is under the Apache License, Version 2.0.",
    "It contains the work of other people. Their licences and notices follow.",
    "Where a library offers a choice of licences, any one of the texts below that names it applies.",
    "",
    "Libraries",
    "",
    *listed,
    f"  {std}",
]
for text, who in texts.values():
    out += ["", "=" * 100, "For: " + ", ".join(dict.fromkeys(who)), "=" * 100, "", text]
out = "\n".join(out) + "\n"

if "--check" in sys.argv:
    if not OUT.exists() or OUT.read_text(encoding="utf-8") != out:
        sys.exit("THIRD-PARTY-NOTICES.txt is out of date: run scripts/notices.py and commit it")
else:
    OUT.write_bytes(out.encode("utf-8"))
print(f"{len(packages)} libraries, {len(texts)} texts, {len(out.encode())} bytes")
