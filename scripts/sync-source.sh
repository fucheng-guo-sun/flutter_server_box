#!/bin/sh
# Copies this checkout to a host that builds the agent, and prints the folder
# it is in, relative to the home there:
#
#   src=$(scripts/sync-source.sh <host>)
#
# What git ignores stays here (a local agent's config and keys, signing keys),
# but for the desk apps the agent embeds. The folder is this script's alone:
# what is not sent is deleted from it (`target` stays), so it is never one a
# person works in.
set -eu

host=${1:-}
[ -n "$host" ] || { sed -n '2,10p' "$0" >&2; exit 2; }
cd "$(dirname "$0")/.."
src='src/serverbox-sync'
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
python3 - > "$stage/files" <<'PY'
import os, subprocess, sys

def listed(repo):
    """What git tracks or would, in [repo] and its submodules."""
    out = subprocess.run(["git", "-C", repo, "ls-files", "-z", "-co", "--exclude-standard"], check=True, capture_output=True).stdout
    for name in dict.fromkeys(out.decode().split("\0")[:-1]):
        path = os.path.normpath(os.path.join(repo, name))
        if os.path.islink(path) or os.path.isfile(path):
            yield path
        elif os.path.exists(os.path.join(path, ".git")):
            yield from listed(path)

files = [*listed("."), *(e.path for e in os.scandir("store/desk") if e.name.endswith(".fsba"))]
sys.stdout.write("".join(f"{f}\0" for f in dict.fromkeys(files)))
PY
mkdir "$stage/tree"
COPYFILE_DISABLE=1 tar --null -T "$stage/files" -cf - | tar -xf - -C "$stage/tree"
# The remote login shell may be fish.
printf 'mkdir -p ~/%s\n' "$src" | ssh "$host" sh -s >&2
rsync -az --delete --exclude target "$stage/tree/" "$host:$src/" >&2
echo "$src"
