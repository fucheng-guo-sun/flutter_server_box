#!/bin/sh
# Prints the app ↔ agent protocol this checkout speaks, for a script that
# calls the agent: a request that names none is an old client's, and refused.
set -eu
n=$(sed -n 's/^pub const PROTOCOL: u32 = \([0-9]*\);$/\1/p' "$(dirname "$0")/../crates/sbm_parser/src/protocol.rs")
[ -n "$n" ] || { echo "no PROTOCOL in crates/sbm_parser/src/protocol.rs" >&2; exit 1; }
echo "$n"
