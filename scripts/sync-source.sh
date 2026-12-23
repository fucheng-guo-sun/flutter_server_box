#!/bin/sh
# Copies this checkout to a host that builds the agent, and prints the folder
# it is in, relative to the home there:
#
#   src=$(scripts/sync-source.sh <host>)
#
# The folder is this script's alone: what is not in the checkout is deleted
# from it (`target` stays), so it is never one a person works in.
set -eu

host=${1:-}
[ -n "$host" ] || { sed -n '2,8p' "$0" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
src='src/serverbox-sync'
# The remote login shell may be fish.
printf 'mkdir -p ~/%s\n' "$src" | ssh "$host" sh -s >&2
rsync -az --delete \
  --exclude target --exclude node_modules --exclude build --exclude .dart_tool --exclude .git \
  --exclude 'frontend/dist' --exclude '.claude/worktrees' --exclude /.worktrees --exclude /.desloppify \
  --exclude .env --exclude .env.release --exclude /monitor/config.toml \
  "$root/" "$host:$src/" >&2
echo "$src"
