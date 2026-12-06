#!/bin/sh
# The check an agent runs before it reports its work done: the format check.
# Claude Code runs it as a Stop hook (.claude/settings.json); other agents and
# people run it by hand. It exits 2 with a message on stderr when it fails.
set -u
cd "$(dirname "$0")/.." || exit 1

# As a Stop hook, the event arrives on stdin. When Claude is already
# continuing because of this hook, let it stop rather than loop.
if [ ! -t 0 ] && grep -q '"stop_hook_active" *: *true'; then
  exit 0
fi

if ! cargo fmt --all -- --check >/dev/null 2>&1; then
  echo "cargo fmt --all -- --check failed: run cargo fmt --all, then check the diff." >&2
  exit 2
fi
