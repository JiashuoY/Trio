#!/bin/sh
# The check an agent runs before it reports its work done: the format check.
# Claude Code runs it as a Stop hook (.claude/settings.json) with --hook; other
# agents and people run it by hand, without arguments. It exits 2 with a
# message on stderr when it fails.
set -u
cd "$(dirname "$0")/.." || exit 1

# As a Stop hook, the event arrives on stdin. When Claude is already
# continuing because of this hook, let it stop rather than loop, so the hook
# blocks a stop once, not every time. Without --hook, stdin is not read.
if [ "${1:-}" = "--hook" ] && grep -q '"stop_hook_active" *: *true'; then
  exit 0
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is not on PATH: install the toolchain from rust-toolchain.toml to run the format check." >&2
  exit 2
fi
if ! cargo fmt --all -- --check >/dev/null 2>&1; then
  echo "cargo fmt --all -- --check failed: run cargo fmt --all, then check the diff." >&2
  exit 2
fi
