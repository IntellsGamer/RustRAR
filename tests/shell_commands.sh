#!/bin/sh
# Shell context-menu batch commands: extract-each, add-to-rar naming.
set -eu
BIN="${1:-target/debug/rustrar}"
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
mkdir "$D/src"; echo hello > "$D/src/a.txt"
"$BIN" a "$D/one.zip" "$D/src/a.txt" >/dev/null
"$BIN" a "$D/two.tar.gz" "$D/src/a.txt" >/dev/null
"$BIN" extract-each "$D/one.zip" "$D/two.tar.gz" >/dev/null
test -f "$D/one/a.txt"
test -f "$D/two/a.txt"
"$BIN" add-to-rar "$D/src" >/dev/null
test -f "$D/src.rar"
"$BIN" add-to-rar "$D/src" >/dev/null
test -f "$D/src (1).rar"
echo shell_commands ok
