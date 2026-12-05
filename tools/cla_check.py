#!/usr/bin/env python3
"""Check that every commit in a range is authored by someone who accepted CLA.md.

Usage: tools/cla_check.py <base revision> <head revision>

Reads the author email of every non-merge commit reachable from the head revision but
not from the base revision, and refuses the range when an email is missing from
CLA-SIGNATURES as it stands at the head revision. See docs/decisions.md#license-and-reuse.
"""

import subprocess
import sys


def git(*arguments):
    return subprocess.run(["git", *arguments], check=True, capture_output=True, text=True).stdout


def signed_emails(text):
    emails = set()
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        if len(fields) != 3 or "@" not in fields[1]:
            raise ValueError(f"CLA-SIGNATURES: malformed line: {line!r}")
        emails.add(fields[1].lower())
    return emails


def main(arguments):
    if len(arguments) != 2:
        print(__doc__.strip().splitlines()[2])
        return 2
    base, head = arguments
    signed = signed_emails(git("show", f"{head}:CLA-SIGNATURES"))
    authors = git("log", "--no-merges", "--format=%H %ae", f"{base}..{head}").split("\n")
    unsigned = []
    for line in filter(None, authors):
        commit, email = line.split(" ", 1)
        if email.lower() not in signed:
            unsigned.append(f"{commit[:12]} by {email}")
    if unsigned:
        print(
            "CLA check failed. Commit authors must accept CLA.md by adding a line to "
            "CLA-SIGNATURES (see CONTRIBUTING.md):",
            *unsigned,
            sep="\n  ",
        )
        return 1
    print(f"CLA check passed for {len(list(filter(None, authors)))} commits.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
