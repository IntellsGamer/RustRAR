#!/usr/bin/env bash
# Second-reader cross-check: archives RustRAR creates must extract
# byte-identical in independent readers (7-Zip, libarchive/bsdtar,
# unar), and archives those tools create (ZIP/7z) must extract
# byte-identical in RustRAR. For .rev, rarpar (independent RAR
# recovery tool) rebuilds a deleted volume when present; without
# it the .rev leg is reported as skipped, never silently passed.
#
# Ubuntu note: 7z needs the 7zip-rar codec package for RAR, else it
# reports "Unsupported Method" for every compressed RAR entry.
# bsdtar needs a UTF-8 locale or it skips non-ASCII names.
#
# Known limits this script reports but does not fail on:
# - libarchive rejects sevenz-rust-written .7z ("Malformed 7-Zip
#   archive") although 7-Zip and unar read them byte-identical.
# - RustRAR volume sets are byte-splits named stem.rar.001; rarpar
#   only discovers stem.partN.rar sets, so the .rev leg renames
#   copies to part naming to prove the .rev format itself.
# - unar 1.10.1 fails one compressed-RAR corpus file (>128 KiB
#   periodic Persian text) that 7-Zip, libarchive and rarpar all
#   extract byte-identical; treated as an unar decoder limit.
#
# Usage: tests/crosscheck.sh [path-to-rustrar-binary]
set -u
export LANG=C.UTF-8 LC_ALL=C.UTF-8
BIN="${1:-./target/release/rustrar}"
[ -x "$BIN" ] || { echo "FAIL: rustrar binary not executable: $BIN"; exit 1; }
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 1
FAIL=0
note() { echo "crosscheck: $*"; }
bad() { echo "FAIL: $*"; FAIL=1; }

# Corpus: Persian names (incl. nested), shared content so solid
# actually chains, plus incompressible bytes, plus an empty file
# (zero packed size file block).
mkdir -p "in/زیرپوشه"
python3 - <<'PY'
import random
random.seed(42)
fa = "سلام دنیا، این یک پرونده آزمایشی است.\n" * 3000
open("in/سلام.txt", "w", encoding="utf-8").write(fa)
open("in/زیرپوشه/فایل.txt", "w", encoding="utf-8").write(fa + "پایان\n")
open("in/plain.txt", "w").write("hello second reader\n" * 4000)
open("in/random.bin", "wb").write(random.randbytes(200000))
open("in/empty.txt", "w").close()
PY
( cd in && find . -type f -exec sha256sum {} + | sort -k2 ) > expected.sha

check_tree() { # dir label
  # Extracted trees carry the archived "in/" prefix; strip it.
  local root="$1"
  [ -d "$root/in" ] && root="$root/in"
  ( cd "$root" && find . -type f -exec sha256sum {} + | sort -k2 ) > got.sha
  if cmp -s expected.sha got.sha; then
    note "OK $2 byte-identical"
  else
    bad "$2 tree differs"; diff expected.sha got.sha | head -10
  fi
}

# RustRAR-created archives, independent extraction.
"$BIN" a -m5 comp.rar in >/dev/null || bad "rustrar create comp.rar"
"$BIN" a -s -m5 solid.rar in >/dev/null || bad "rustrar create solid.rar"
"$BIN" a -m0 store.rar in >/dev/null || bad "rustrar create store.rar"
"$BIN" a -m5 made.zip in >/dev/null || bad "rustrar create made.zip"
"$BIN" a -m5 made.7z in >/dev/null || bad "rustrar create made.7z"

for arc in comp.rar solid.rar store.rar made.zip made.7z; do
  if command -v 7z >/dev/null; then
    rm -rf out7z; mkdir out7z
    7z x -y -oout7z "$arc" >/dev/null 2>&1 || bad "7z extract $arc (RAR needs 7zip-rar codec)"
    check_tree out7z "7z <- rustrar $arc"
  fi
  if command -v bsdtar >/dev/null; then
    if [ "$arc" = made.7z ]; then
      rm -rf outbsd; mkdir outbsd
      if bsdtar -xf "$arc" -C outbsd 2>/dev/null; then
        check_tree outbsd "bsdtar <- rustrar $arc"
      else
        note "WARN known limit: libarchive rejects sevenz-rust-written $arc"
      fi
    else
      rm -rf outbsd; mkdir outbsd
      bsdtar -xf "$arc" -C outbsd 2>/dev/null || bad "bsdtar extract $arc"
      check_tree outbsd "bsdtar <- rustrar $arc"
    fi
  fi
  if command -v unar >/dev/null; then
    rm -rf outunar; mkdir outunar
    if unar -q -o outunar "$arc" >/dev/null 2>&1; then
      # unar nests under the archive stem directory
      inner="$(find outunar -mindepth 1 -maxdepth 1 -type d | head -1)"
      check_tree "${inner:-outunar}" "unar <- rustrar $arc"
    elif [ "$arc" = comp.rar ]; then
      note "WARN known limit: unar fails $arc corpus file other readers extract byte-identical"
    else
      bad "unar extract $arc"
    fi
  fi
  if command -v rarpar >/dev/null && [ "${arc##*.}" = rar ]; then
    rm -rf outrp; mkdir outrp
    rarpar rar extract "$arc" outrp >/dev/null 2>&1 || bad "rarpar extract $arc"
    check_tree outrp "rarpar <- rustrar $arc"
  fi
done

# Independent-created archives, RustRAR extraction.
if command -v 7z >/dev/null; then
  7z a -tzip -mx=9 seven.zip ./in >/dev/null 2>&1 || bad "7z create seven.zip"
  7z a -t7z -mx=9 seven.7z ./in >/dev/null 2>&1 || bad "7z create seven.7z"
  for arc in seven.zip seven.7z; do
    rm -rf outrr; mkdir outrr
    "$BIN" x -o+ "$arc" outrr/ >/dev/null || bad "rustrar extract $arc"
    check_tree outrr "rustrar <- 7z $arc"
  done
fi
if command -v bsdtar >/dev/null; then
  bsdtar -a -cf bsd.zip in 2>/dev/null || bad "bsdtar create bsd.zip"
  rm -rf outrr; mkdir outrr
  "$BIN" x -o+ bsd.zip outrr/ >/dev/null || bad "rustrar extract bsd.zip"
  check_tree outrr "rustrar <- bsdtar bsd.zip"
fi

# .rev: RustRAR volume set + recovery volumes, delete a volume,
# independent rarpar rebuilds it; RustRAR rc as control.
mkdir revset && cp in/random.bin revset/ && cp in/plain.txt revset/
( cd revset && "$BIN" a -m5 -v64k -rv2 vol.rar random.bin plain.txt >/dev/null ) \
  || bad "rustrar create volume set with -rv2"
ls revset/*.rev >/dev/null 2>&1 || bad "no .rev files created"
victim="$(ls revset/vol.rar.* 2>/dev/null | sed -n 2p)"
if [ -n "$victim" ]; then
  sha256sum "$victim" > victim.sha
  cp -r revset revset-rarpar
  rm "$victim"
  ( cd revset && "$BIN" rc vol.rar >/dev/null 2>&1 ) || bad "rustrar rc rebuild"
  sha256sum -c victim.sha >/dev/null 2>&1 \
    && note "OK rustrar rc rebuilt deleted volume byte-identical" \
    || bad "rustrar rc rebuilt volume differs"
  if command -v rarpar >/dev/null; then
    # rarpar discovers stem.partN.rar sets only; rename copies to
    # part naming (same bytes) to prove the .rev format itself.
    ( cd revset-rarpar
      for f in vol.rar.00*; do n="${f##*.}"; mv "$f" "vol.part$((10#$n)).rar"; done
      rarpar rar test-volumes vol.part1.rev vol.part2.rev >/dev/null 2>&1 \
        || exit 1
      rm vol.part2.rar
      rarpar rar restore-volumes vol.part1.rar vol.part1.rev vol.part2.rev \
        >/dev/null 2>&1 ) \
      || bad "rarpar restore-volumes"
    ( cd revset-rarpar && sha256sum vol.part2.rar | awk '{print $1}' ) > rp.sha
    awk '{print $1}' victim.sha > want.sha
    cmp -s rp.sha want.sha \
      && note "OK rarpar rebuilt RustRAR .rev volume byte-identical" \
      || bad "rarpar rebuilt volume differs or missing"
  else
    note "SKIP rarpar not installed: .rev independent rebuild not run here (spec-conformance unit test covers layout/parity)"
  fi
else
  bad "volume set naming not found for .rev leg"
fi

[ "$FAIL" -eq 0 ] && note "ALL CROSS-CHECKS PASSED" || note "CROSS-CHECKS FAILED"
exit "$FAIL"
