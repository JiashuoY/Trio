#!/usr/bin/env python3
"""Check that every commit in a range carries a Developer Certificate of Origin sign-off.

Usage: tools/dco_check.py <base revision> <head revision>

Each commit in base..head, merge commits aside, must have a `Signed-off-by:` trailer
whose email is the commit author's email, as `git commit -s` adds. See CONTRIBUTING.md
and docs/decisions.md#license-and-reuse.
"""

import re
import subprocess
import sys

SIGN_OFF = re.compile(r"^Signed-off-by:[ \t]*[^\n]*<([^<>\s]+)>[ \t]*$", re.MULTILINE)


def git(*arguments):
    return subprocess.run(
        ["git", *arguments], check=True, capture_output=True, text=True
    ).stdout


def main():
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    base, head = sys.argv[1], sys.argv[2]
    commits = git("rev-list", "--no-merges", f"{base}..{head}").split()
    problems = []
    for commit in commits:
        author = git("show", "-s", "--format=%ae", commit).strip()
        message = git("show", "-s", "--format=%B", commit)
        signed = {email.lower() for email in SIGN_OFF.findall(message)}
        if author.lower() not in signed:
            subject = git("show", "-s", "--format=%s", commit).strip()
            problems.append(f"{commit[:12]} {subject} (author {author})")
    if problems:
        print(
            "DCO check failed. Each commit needs a sign-off by its author; amend it with "
            "`git commit --amend -s` or sign a range off with `git rebase --signoff` "
            "(see CONTRIBUTING.md):",
            *problems,
            sep="\n  ",
        )
        return 1
    print(f"DCO check passed for {len(commits)} commits.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
