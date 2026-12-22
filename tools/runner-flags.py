#!/usr/bin/env python3
"""Print the npx and uvx option tables that lib/omakeel/agents.py keeps.

npx reads its options with npm's own tables: every npm config that is a
Boolean is a switch, every other npm config takes a value, and every short or
alias name expands through npm's shorthands. uvx takes a value for each
option its help shows with <VALUE>. Run this after an npm or uv upgrade and paste the output over the tables in
agents.py. It runs `node` against the installed npm and `uvx --help`, and
reads nothing else.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

NODE_SCRIPT = """
const { definitions, shorthands } = require(process.argv[1] + "/node_modules/@npmcli/config/lib/definitions")
const switches = Object.entries(definitions)
  .filter(([, { type }]) => type === Boolean || (Array.isArray(type) && type.includes(Boolean)))
  .map(([key]) => key)
const values = Object.keys(definitions).filter((key) => !switches.includes(key))
process.stdout.write(JSON.stringify({ switches, values, shorthands }))
"""
UV_VALUE = re.compile(r"^\s+(?:(-[A-Za-z]), )?(--[a-z][a-z0-9-]*) <[A-Z_]+>")


def npm_root():
    npm = os.path.realpath(shutil.which("npm") or "")
    for candidate in (npm, subprocess.run(["npm", "root", "-g"], capture_output=True, text=True).stdout.strip()):
        root = candidate
        while root and root != "/":
            if os.path.isfile(os.path.join(root, "bin", "npx-cli.js")):
                return root
            root = os.path.dirname(root)
        nested = os.path.join(candidate, "npm")
        if os.path.isfile(os.path.join(nested, "bin", "npx-cli.js")):
            return nested
    raise SystemExit("npm not found")


def wrap(name, items):
    words = ", ".join(json.dumps(item) for item in items)
    print(f"{name} = frozenset({{{words}}})")


def main():
    root = npm_root()
    version = json.load(open(os.path.join(root, "package.json"), encoding="utf-8"))["version"]
    npm = json.loads(subprocess.run(["node", "-e", NODE_SCRIPT, root], capture_output=True, text=True, check=True).stdout)
    help_text = subprocess.run(["uvx", "--help"], capture_output=True, text=True, check=True).stdout
    uv_version = subprocess.run(["uvx", "--version"], capture_output=True, text=True).stdout.strip()
    values = set()
    for line in help_text.splitlines():
        match = UV_VALUE.match(line)
        if match:
            values.update(name for name in match.groups() if name)
    print(f"# From npm {version}.")
    wrap("NPM_SWITCHES", sorted(npm["switches"]))
    wrap("NPM_VALUES", sorted(npm["values"]))
    print("NPM_SHORTHANDS = " + json.dumps(dict(sorted(npm["shorthands"].items()))))
    print(f"# From {uv_version} --help.")
    wrap("UVX_VALUES", sorted(values))


if __name__ == "__main__":
    main()
