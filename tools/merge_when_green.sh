#!/bin/sh
# Merge a pull request once every check run on its head commit has passed.
#
# Usage: tools/merge_when_green.sh <pull-request-number> <head-sha>
#
# The script waits until the required checks exist and every check run on the
# head commit has completed. It refuses when any check fails, when the pull
# request is a draft or not open, or when its head is not the given commit.
# It then squash-merges, telling GitHub the expected head so that a push made
# in the meantime stops the merge.
#
# MERGE_REPO names another repository (owner/name). MERGE_POLL_SECONDS and
# MERGE_TIMEOUT_SECONDS set how often to look and how long to wait.
set -eu

if [ $# -ne 2 ]; then
  echo "usage: $0 <pull-request-number> <head-sha>" >&2
  exit 64
fi
pr=$1
sha=$2
repo=${MERGE_REPO:-JiashuoY/trio}
poll=${MERGE_POLL_SECONDS:-20}
timeout=${MERGE_TIMEOUT_SECONDS:-5400}
# Check runs that must be present and successful, separated by "|".
required="Rust workspace checks|Developer Certificate of Origin"

case $pr in
  '' | *[!0-9]*) echo "not a pull request number: $pr" >&2; exit 64 ;;
esac
case $sha in
  *[!0-9a-f]*) echo "not a full commit SHA: $sha" >&2; exit 64 ;;
esac
if [ ${#sha} -ne 40 ]; then
  echo "not a full commit SHA: $sha" >&2
  exit 64
fi

# Refuse unless the pull request is open, not a draft, and at the given head.
check_head() {
  state=$(gh api "repos/$repo/pulls/$pr" --jq '"\(.state) \(.draft) \(.head.sha)"') || {
    echo "refused: could not read pull request #$pr" >&2
    exit 1
  }
  case $state in
    "open false $sha") ;;
    "open true "*) echo "refused: pull request #$pr is a draft" >&2; exit 1 ;;
    "open false "*) echo "refused: the head of #$pr is ${state##* }, not $sha" >&2; exit 1 ;;
    *) echo "refused: pull request #$pr is not open ($state)" >&2; exit 1 ;;
  esac
}

deadline=$(($(date +%s) + timeout))
while :; do
  check_head
  # A failed read is retried at the next poll, until the deadline.
  if ! runs=$(gh api "repos/$repo/commits/$sha/check-runs?per_page=100" \
    --jq '.check_runs[] | [.name, .status, (.conclusion // "")] | @tsv'); then
    runs=
    report="waiting: could not read the check runs"
  else
  report=$(printf '%s\n' "$runs" | awk -F '\t' -v required="$required" '
    BEGIN { n = split(required, names, "|"); for (i = 1; i <= n; i++) want[names[i]] = 1 }
    NF == 0 { next }
    {
      seen[$1] = 1
      if ($2 != "completed") { pending++; next }
      if ($3 == "success") next
      if (!($1 in want) && ($3 == "neutral" || $3 == "skipped")) next
      print "failed: " $1 " (" $3 ")"
    }
    END {
      for (name in want) if (!(name in seen)) print "waiting: " name " has not started"
      if (pending) print "waiting: " pending " check run(s) in progress"
    }')
  fi
  if printf '%s\n' "$report" | grep -q '^failed: '; then
    printf '%s\n' "$report" | grep '^failed: ' >&2
    echo "refused: a check failed on $sha" >&2
    exit 1
  fi
  if [ -z "$report" ]; then
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    printf '%s\n' "$report" >&2
    echo "refused: the checks did not finish within $timeout seconds" >&2
    exit 1
  fi
  sleep "$poll"
done

printf '%s\n' "$runs" | cut -f1,3
check_head
gh api -X PUT "repos/$repo/pulls/$pr/merge" -f merge_method=squash -f sha="$sha" \
  --jq '"merged=\(.merged) \(.sha)"'
