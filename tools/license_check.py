#!/usr/bin/env python3
"""Check that every Rust dependency is permissively licensed.

Reads `cargo metadata` for every target platform and accepts a crate when one of the
alternatives in its SPDX license expression uses only the permissive licenses listed
below. Copyleft licenses (GPL, LGPL, AGPL, MPL, EPL, and the like) are refused, as is a
crate with no license. Trio's own crates must be licensed MIT OR Apache-2.0. Permissive
dependencies keep Trio, and the software built on it, free of copyleft terms. See
docs/decisions.md#license-and-reuse.
"""

import json
import re
import subprocess
import sys

PROJECT_LICENSE = "MIT OR Apache-2.0"

# Permissive licenses whose code may be used under Trio's own license and in
# closed-source software built on it, keeping their notices.
COMPATIBLE = {
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "ISC",
    "MIT",
    "MIT-0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "Zlib",
}


def alternatives(expression):
    """The license sets an SPDX expression offers, as lists of required licenses.

    Handles OR, AND, parentheses, and the legacy `/` separator meaning OR.
    """
    tokens = re.findall(r"\(|\)|[^\s()]+(?:\s+WITH\s+[^\s()]+)?", expression.replace("/", " OR "))
    position = 0

    def parse_or():
        nonlocal position
        options = parse_and()
        while position < len(tokens) and tokens[position] == "OR":
            position += 1
            options = options + parse_and()
        return options

    def parse_and():
        nonlocal position
        options = parse_term()
        while position < len(tokens) and tokens[position] == "AND":
            position += 1
            right = parse_term()
            options = [left + other for left in options for other in right]
        return options

    def parse_term():
        nonlocal position
        token = tokens[position]
        position += 1
        if token == "(":
            options = parse_or()
            position += 1
            return options
        return [[token]]

    return parse_or()


def acceptable(expression):
    return any(all(name in COMPATIBLE for name in option) for option in alternatives(expression))


def main():
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    problems = []
    for package in metadata["packages"]:
        name = f"{package['name']} {package['version']}"
        license_expression = package.get("license")
        if package["source"] is None:
            if license_expression != PROJECT_LICENSE:
                problems.append(f"{name}: workspace crate must be licensed {PROJECT_LICENSE}")
        elif not license_expression:
            problems.append(f"{name}: no SPDX license expression")
        elif not acceptable(license_expression):
            problems.append(f"{name}: {license_expression} is not a known permissive license")
    if problems:
        print("License check failed:", *problems, sep="\n  ")
        return 1
    print(f"License check passed for {len(metadata['packages'])} crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
