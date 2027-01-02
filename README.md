<div align="center">

<img src="assets/rustrar-logo.png" alt="RustRAR logo" width="220">

# RustRAR

### The familiar archive manager, rebuilt in Rust — free, open source, and faster.

**No trial. No nag screens. No license fee. Ever.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-10.8.49-orange.svg)](https://github.com/IntellsGamer/RustRAR/releases/latest)
[![Latest release](https://img.shields.io/github/v/release/IntellsGamer/RustRAR?color=orange)](https://github.com/IntellsGamer/RustRAR/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/IntellsGamer/RustRAR/total?color=brightgreen)](https://github.com/IntellsGamer/RustRAR/releases)
[![CI](https://github.com/IntellsGamer/RustRAR/actions/workflows/build.yml/badge.svg)](https://github.com/IntellsGamer/RustRAR/actions/workflows/build.yml)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6.svg)](#download)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-DEA584.svg)](https://www.rust-lang.org/)
[![Stars](https://img.shields.io/github/stars/IntellsGamer/RustRAR?style=social)](https://github.com/IntellsGamer/RustRAR/stargazers)
[![Forks](https://img.shields.io/github/forks/IntellsGamer/RustRAR?style=social)](https://github.com/IntellsGamer/RustRAR/forks)
[![Last commit](https://img.shields.io/github/last-commit/IntellsGamer/RustRAR)](https://github.com/IntellsGamer/RustRAR/commits)
[![Repo size](https://img.shields.io/github/repo-size/IntellsGamer/RustRAR)](https://github.com/IntellsGamer/RustRAR)
[![Issues](https://img.shields.io/github/issues/IntellsGamer/RustRAR)](https://github.com/IntellsGamer/RustRAR/issues)
[![Free forever](https://img.shields.io/badge/free-forever-brightgreen.svg)](#download)
[![No trial](https://img.shields.io/badge/trial-none%2C%20ever-success.svg)](#download)

[Download](#download) · [Screenshots](#screenshots) · [Benchmarks](#benchmarks) · [Features](#features) · [CLI](#command-line) · [License](#license)

</div>

---

RustRAR is a **drop-in archive manager for Windows**: the same menus, dialogs,
toolbar, Explorer context menu and command-line conventions you already know,
rebuilt from scratch in Rust as a native Win32 application — light **and**
dark theme included.

It creates and extracts **RAR, ZIP, 7z and TAR** (plain and compressed),
and extracts single-stream formats (GZ, BZ2, XZ, ZST and more). It claims
your archive file associations on install and puts the classic cascaded
**RustRAR** submenu back in Explorer's
right-click menu. If you can use the archiver you've used for twenty years,
you already know RustRAR — except this one is **free for everyone, forever**,
and in our benchmarks it archives and extracts faster than the original
in most cases — see the honest numbers below, including the ones it
loses.

> RustRAR is an independent implementation, not affiliated with or
> endorsed by any other archiver. Compatibility and behavior are
> checked against the original archiver and independent readers as
> oracles; the RAR codec is built in. The vendored sevenz-rust
> (Apache-2.0) is credited in NOTICE; other dependencies are the
> crates named in `Cargo.toml` and `shell/Cargo.toml`, under their
> own licenses. Artwork is original to this project (see
> [License](#license)).

## Download

> ⚠️ **Warning: versions older than 10.8.49 are unstable — do not use
> them.** They contain known bugs that are fixed in current releases.
> Only the latest release is supported; always download that one.

<div align="center">

| | |
|---|---|
| **Installer** (recommended) | [RustRAR-10.8.49-Setup.exe](https://github.com/IntellsGamer/RustRAR/releases/download/v10.8.49/RustRAR-10.8.49-Setup.exe) |
| **Portable** (no install) | [RustRAR-10.8.49-Portable.zip](https://github.com/IntellsGamer/RustRAR/releases/download/v10.8.49/RustRAR-10.8.49-Portable.zip) |
| **Source** | [RustRAR-10.8.49-Source.zip](https://github.com/IntellsGamer/RustRAR/releases/download/v10.8.49/RustRAR-10.8.49-Source.zip) |
| **All releases** | [github.com/IntellsGamer/RustRAR/releases](https://github.com/IntellsGamer/RustRAR/releases) |

</div>

With its file-associations component selected (the default), the
installer registers RustRAR in "Open with" and **Settings → Default
apps** for the archive extensions it handles — ZIP, 7z, RAR, TAR and
its compressed forms (including TBZ), GZ, BZ2, XZ, ZST, and the
unpack-only legacy types (ISO, UDF, CAB, ARJ, LZH, LHA, UUE, UU, Z)
among others — and claims the
machine-wide defaults for them outright. It also adds the Explorer
context-menu cascade. Windows 11 may still show its one-time
"How do you want to open this file?" picker the first time — pick
**RustRAR → Always** once and double-clicking archives just works from then on.

## What's new in 10.8.49

- **Legacy formats tile exactly or refuse.** Cabinet
  folders whose entries overlap or leave holes, a later
  cabinet of a set standing alone, directory entries
  carrying data, duplicate or oversized LZH extension
  headers, UDF descriptor sequences past the old scan
  bound, and uuencoded lines with nonzero padding bits
  are no longer read as clean archives.
- **Header encryption cannot be downgraded by a later
  switch.** `-hp` followed by `-p` or a saved password
  keeps file names encrypted, updating a header-encrypted
  7z archive preserves that protection, and a real file
  with a padding-shaped name is listed and extracted
  like any other.
- **Settings, profiles and the vault stay put.**
  Exports refuse to overwrite the vault, profiles,
  history or ini files; profile snapshots and applies
  judge secrets in every field they persist; creating
  a vault or changing its master password asks for
  confirmation, replacing a saved password says so,
  and a linked vault folder is refused.
- **Secrets are recognized in more spellings.**
  Assignments wrapped across lines, spaced keys, PGP
  and age private keys, and JSON web tokens in either
  header order are kept out of settings snapshots, and
  a boolean value only counts as a flag under a
  flag-shaped key.
- **Work limits cover every derivation.** ZIP AES,
  the password vault and archive signing now charge
  the same shared password-hashing budget as RAR and
  7z, and rename validation stays fast on archives
  with very many entries.
- **More files are recognized for what they are.**
  SQLite, Parquet, ORC and Avro files and MBR disk
  images are refused as foreign content instead of
  being overwritten, `.udf` images open like `.iso`
  ones, and appended data after a signed-checksum tar
  is reported instead of dropped.

## What's new in 10.8.48

- **Damaged and disguised archives fail closed.**
  Truncated files, archives glued together or hidden
  behind other data, and hybrid disc images are now
  recognized for what they are and refused or reported
  incomplete, instead of reading as clean. Salvaging a
  damaged archive says so when part of it had to be
  dropped.
- **Encryption stays encryption.** Salvaging or
  converting an encrypted archive never quietly turns
  it into a plain one, header encryption (`-hp`) always
  hides the file names, and every encrypted folder of a
  7z archive gets its own fresh salt and IV. A password
  vault file (or its lock file) that is itself a link
  is refused instead of followed.
- **Work limits cover the whole operation.** In the
  formats where the archive chooses the password-hash
  cost (RAR and 7z), forged archives that demand
  endless hashing are stopped by one shared budget
  across the archives, entries and retries of an
  operation, so reopening a file cannot restart the
  allowance.
- **Decisions apply to the file you saw.** Rename,
  archive-information and dialog actions that act on a
  listed archive re-check it against the exact archive
  version that was listed; if the file changed
  underneath, the operation refuses instead of acting
  on different bytes.
- **Releases carry their source.** Each release now
  publishes the Source archive built from the same
  tagged commit as the installer and portable builds,
  and re-running a release never replaces published
  files with different ones.

## Screenshots

<div align="center">

**Main window — dark**

<img src="docs/images/main-dark-v3.png" alt="RustRAR main window, dark theme" width="820">

**Main window — light**

<img src="docs/images/main-light-v3.png" alt="RustRAR main window, light theme" width="820">

**Archive name and parameters — RAR / ZIP / 7z / TAR, with TAR subtype**

<img src="docs/images/add-formats.png" alt="RustRAR Add dialog with RAR, ZIP, 7z and TAR formats and the TAR subtype dropdown open" width="560">

**Archive name and parameters — dark**

<img src="docs/images/add-dark-v2.png" alt="RustRAR Add dialog, dark theme" width="560">

**Settings — default archive format**

<img src="docs/images/settings-default-format.png" alt="RustRAR Settings, Compression tab, default archive format" width="560">

**Explorer context menu**

<img src="docs/images/context-menu-v3.png" alt="RustRAR cascaded Explorer context menu" width="475">

</div>

## Benchmarks

Measured head-to-head against the original archiver in a manually
dispatched CI benchmark run (the workflows do not run on every
push), on the same runner, same files, same settings. Lower is
better. Every benchmark cell archives, extracts, and then verifies
every extracted file byte-for-byte (SHA-256) — a fast wrong answer
fails the run. The recorded matrix behind the tables below is
**72 cells, 0 failures**; numbers are from that run, not a live
guarantee for every later commit.

### Small and many-file corpora

Large = 22 MiB mixed corpus, many = 5,000 small files, small = 202
tiny files. Times are in seconds — **lower is better** (faster).
Size is the resulting archive size — smaller is better.

| Test | Archive time, RustRAR (s, lower = faster) | Archive time, original (s) | Extract time, RustRAR (s, lower = faster) | Extract time, original (s) | Archive size (RustRAR / original) | Peak memory MiB (RustRAR / original) |
|---|---:|---:|---:|---:|---:|---:|
| RAR Normal `-m3 -mt4`, large | **0.40 s** | 0.52 s | 0.12 s | 0.12 s | **4.00 / 4.03 MiB** | **39 / 302** |
| RAR Normal `-m3 -mt1`, large | **0.64 s** | 0.81 s | **0.12 s** | 0.13 s | **4.00 / 4.03 MiB** | **64 / 301** |
| RAR Best `-m5 -mt4`, large | **0.53 s** | 0.67 s | 0.12 s | 0.12 s | **4.00 / 4.03 MiB** | **67 / 577** |
| RAR Best `-m5 -mt1`, large | 2.34 s | **1.14 s** | **0.06 s** | 0.08 s | **4.00 / 4.03 MiB** | **78 / 572** |
| RAR Normal `-m3 -mt4`, many | **0.76 s** | 5.05 s | **1.88 s** | 6.76 s | **0.66 / 0.68 MiB** | **19 / 24** |
| RAR Best `-m5 -mt4`, many | **0.79 s** | 5.31 s | **1.92 s** | 6.63 s | **0.63 / 0.68 MiB** | **19 / 27** |
| RAR solid `-mt4`, many | **1.45 s** | 5.06 s | **1.65 s** | 6.88 s | **0.21 / 0.26 MiB** | **21 / 157** |
| RAR encrypted `-mt4`, many | **0.80 s** | 6.03 s | **1.86 s** | 7.20 s | **0.95 / 0.98 MiB** | **19 / 25** |
| RAR header-encrypted volumes, solid, `-mt4`, many | **1.58 s** | 7.20 s | **1.70 s** | 7.48 s | **0.61 / 0.62 MiB** | **21 / 157** |
| RAR Normal `-m3 -mt4`, small | **0.13 s** | 0.33 s | **0.13 s** | 0.44 s | **0.02 / 0.03 MiB** | **10 / 24** |

The rest of the 72-cell matrix (Store/Fastest/Fast/Good, dictionary
128 KiB–64 MiB, volumes, recovery, ZIP/7z/TAR family) is in the CI
benchmark summary. Two honest exceptions above: single-threaded Best
archiving is slower than the original, and Store mode is a tie at
best. Everything else measured here is faster, usually by a lot on
many-file corpora, at a fraction of the peak memory.

### Large corpus (~550 MiB)

200 MiB text + 150 MiB random + 50 MiB exe-like + 50 MiB PCM + 5,000
small files. Times are median seconds — **lower is better** (faster).
Size is the resulting archive size — smaller is better.

| Test | Time, RustRAR (s, lower = faster) | Time, original (s) | Archive size (RustRAR / original) |
|---|---:|---:|---:|
| Normal archive, 1 thread | **16.33 s** | 60.83 s | 174.1 / **154.5 MiB** |
| Normal archive solid, 1 thread | **16.81 s** | 59.67 s | 173.7 / **154.4 MiB** |
| Normal archive, 4 threads | **5.79 s** | 26.17 s | 174.3 / **154.5 MiB** |
| Normal archive solid, 4 threads | **7.68 s** | 25.76 s | 173.9 / **154.4 MiB** |
| Best archive, 1 thread | **10.70 s** | 57.05 s | **153.9 / 154.5 MiB** |
| Best archive solid, 1 thread | **11.24 s** | 56.99 s | **153.5 / 154.4 MiB** |
| Best archive, 4 threads | **5.77 s** | 24.16 s | **154.0 / 154.5 MiB** |
| Best archive solid, 4 threads | **7.76 s** | 22.91 s | **153.6 / 154.4 MiB** |

At this scale RustRAR is faster in every row above. Normal mode
trades ratio for speed — its archives are about 13% larger — while
**Best mode is both faster and smaller than the original in every
measured configuration**, solid and non-solid, single- and
multi-threaded.

## Why switch?

You already know this program. Same menus, same toolbar, same dialogs,
same right-click cascade, same CLI switches your scripts use — except:

- 🚫 **No trial. No nag screens. No "please purchase" countdown.** Ever.
- ⚡ **Faster in most benchmarked cases** — every Normal-mode row at
  every scale measured, at a fraction of the memory (tables above,
  including the rows it loses).
- 🌙 **Light + dark themes**, native Win32 throughout.
- 🔓 **Open source, MIT.** Read it, fork it, ship it. Your archiver answers to you.
- 🛡️ **Safety built in**: archive-bomb guard on actual decompressed bytes,
  path-traversal protection, hostile-archive hardening.
- 🦀 **Written in Rust**, memory-safe by construction; the main
  application is one small executable (the installed product also
  carries the Explorer shell-extension DLLs).

## Features

| | |
|---|---|
| **Formats** | Create/extract RAR, ZIP, 7z, TAR (plain/GZ/BZ2/XZ/ZST — all in the Add dialog, TAR subtype dropdown included); extract single-stream GZ, BZ2, XZ, ZST. Unpack-only legacy CAB/ARJ/LZH/UUE/Z/ISO/UDF list/extract/test — see Formats below |
| **Native RAR decoder** | Fully built-in RAR/RAR5 decoding — solid, encrypted, header-encrypted, volumes, PPMd, filters, comments. The RAR codec itself is native; other formats use the crates named in `Cargo.toml` |
| **Familiar UI** | Same menus, toolbar, dialogs, mnemonics and accelerators — native Win32, light + dark |
| **Explorer integration** | Cascaded right-click submenu: Open, Add to archive / RAR, compress-and-email, Extract files… / here / each / to folder (Test, Convert and Add to ZIP are opt-in in Settings) |
| **Compression** | Store → Best, solid archives, `-md` dictionary 64k–64g (declared window 128 KiB–64 GiB; benchmarked to 64 MiB), multithreaded create and extract (`-mt`), profiles |
| **Parallel extraction** | Non-solid archives extract across cores by default (CPU cores, up to 8, memory-capped by dictionary; `-mt1` for sequential); solid stays sequential, as it must |
| **Volumes** | Native multi-volume RAR (`part1.rar`, `part2.rar`, …) plus `.rev` recovery volumes |
| **Recovery** | Recovery record, repair, authenticity verification |
| **Encryption** | Password-protected archives (ZIP AES-256, 7z AES-256, RAR AES), encrypted password manager |
| **SFX** | Self-extracting archives with script, icon and options |
| **Safety** | Archive-bomb guard on actual decompressed bytes, path-traversal protection |
| **CLI** | Full RAR-style command line: `a l t x e d rn u f` and much more |

## Command line

```text
rustrar a archive.rar files...      create archive
rustrar l archive.rar               list contents
rustrar t archive.rar               test integrity
rustrar x archive.rar               extract with paths
rustrar a -s -m5 -mt4 solid.rar dir solid, best, 4 threads
```

Exit codes follow the classic convention, so existing scripts keep
working:

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Finished with warnings (non-fatal) |
| `2` | Fatal error |
| `3` | Checksum error (CRC or hash mismatch) |
| `4` | Archive is locked |
| `5` | Write error |
| `6` | Cannot open the archive (including missing) |
| `7` | Usage error (unknown command or switch, bad value) |
| `8` | Out of memory |
| `9` | Cannot create the file or archive |
| `10` | No matching files or entries |
| `11` | Wrong or missing password |
| `12` | Read error |
| `13` | Bad or damaged archive |
| `14` | Delete error |
| `15` | A user limit was exceeded |
| `255` | Stopped by the user |

Environment variables for an operation use the `RUSTAR_` prefix
(for example `RUSTAR_CONFIG`, `RUSTAR_VAULT`,
`RUSTAR_PASSWORD`, `RUSTAR_MASTER_PASSWORD`,
`RUSTAR_MAX_TOTAL_BYTES`); the
front-end theme choice uses `RUSTRAR_THEME`. The two spellings
are deliberate and are not interchangeable.

## Join us ⭐

RustRAR is built in the open and moving fast — new releases land
constantly, the manually dispatched CI build workflow captures
dialog screenshots in light and dark theme as evidence and drives
the key dialogs in separate steps with hard assertions, and
interoperability is byte-checked both ways against the original
archiver in the manually dispatched decoder-oracle workflow: the
most recent recorded oracle run was
**442 pass / 0 fail** (24 documented skips where the
original console tool cannot read a format at all) covering
solid/encrypted/header-encrypted/volume/recovery/comment/SFX
combinations, hostile names, corruption and wrong-password
negatives, and mutation commands — original creates, RustRAR
extracts; RustRAR creates, original extracts; trees compared
byte-for-byte.

- ⭐ **Star the repo** so more people find a free, faster alternative.
- 🐛 **Found a bug or a weird archive?** Open an issue — hostile test
  files are especially welcome.
- 🔧 **Want to contribute?** The codebase is plain Rust, the
  manually dispatched CI workflows build and test everything
  (see [Building and testing](#building-and-testing)), and the
  CLI/GUI/format layers are cleanly separated.
- 📣 **Tell a friend** who's still clicking through trial dialogs.

The familiar archive manager, rebuilt in Rust. Free for everyone, forever.

---

## Use
- GUI: run `rustrar.exe`. When the installer's file-associations
  component is selected (the default), RustRAR is registered in
  "Open with" and Settings > Default apps for the archive extensions
  it handles (ZIP, 7z, RAR, TAR/TGZ and the other compressed TAR
  forms (including TBZ), GZ, BZ2, XZ, ZST, ISO, UDF, CAB, ARJ, LZH,
  LHA, JAR, ZIPX, UUE, UU, Z,
  REV, 001 and more), and the installer claims the machine-wide
  extension defaults outright; it never overrides your per-user
  choice, which Windows may still ask you to confirm once in the
  picker. Uninstall removes
  the registration and clears any extension default still pointing
  at RustRAR, so no dangling ProgId is left behind.
- CLI: `rustrar l|x|e|a|t <archive> ...`, plus `repair`, `protect`,
  `hash`, `convert`, `comment`, `split`/`join`, `sfx`, `bench`, `info`,
  `d` delete, `rn` rename (ZIP and RAR archives only;
  other formats refuse), `u` update, `f` freshen, `find`, `cat`, `config`,
  `scan` (run configured `scan_cmd` per extracted file, `%f` = path),
  `lock`/`unlock` (RAR lock flag; ZIP has no lock flag in its
  format, so ZIP lock is a RustRAR comment marker that RustRAR's
  modification commands refuse on and other tools ignore).
  Password manager: `passwords list|add <name>|delete <name>|change-master`
  stores named archive passwords in an encrypted vault beside the
  config (PBKDF2-HMAC-SHA256 at 600,000 rounds + AES-256-CBC + HMAC;
  a vault or lock file that is itself a link is refused), master
  password from `RUSTAR_MASTER_PASSWORD` or stdin, saved password from
  `RUSTAR_SAVED_PASSWORD` or stdin, never argv); use one with
  `-pm<name>`. GUI: Options > Password manager.
  Options: `-p<password>` (ZIP AES-256, 7z AES-256; tar refuses),
  `-0`..`-9` compression level (0 = store), `-f` freshen existing
  files only, `-u` update files, `--force` overwrite,
  `--method store|deflate|bzip2|xz|zstd|lzma2` where the format supports
  it, `--solid`/`-s[=e|d|N]` for 7z and RAR (ZIP has no solid
  concept in its spec, TAR is uncompressed; each refuses with its
  reason), `-v<size>` volumes (RAR writes native multi-volume
  `out.part1.rar`, `out.part2.rar`, ... with volume flags and
  split-file continuation headers, chained by readers from
  part1; other formats byte-split as `out.zip.001`... and are
  reassembled transparently on list/test/extract; recovery
  volumes: RAR sets get RAR5-format `.partN.rev` files, other
  formats get RustRAR's own `.rev` parity; `rc` rebuilds
  missing/damaged volumes from either),
  `-ep`/`-ep1` path modes, `-o+`/`-o-`/`-or` overwrite modes.
  Archive-bomb guard: decompression is capped on actual bytes at
  each ZIP entry's declared size (declared-small/actual-huge fails
  closed instead of filling disk/RAM); set
  `RUSTAR_MAX_TOTAL_BYTES=<n>` to also cap an archive's total
  declared unpacked size.
- GUI: archive manager with folder navigation (double-click, Up,
  breadcrumb), search filter, selection totals, drag-and-drop
  open/create, Ctrl+O/Ctrl+E, password field, compression level
  slider, method dropdown, solid toggle, overwrite-mode dropdown,
  Scan, Repair and Convert buttons. The Add dialog's Archive format
  group offers RAR / ZIP / 7z / TAR with a TAR subtype dropdown
  (tar, tar.gz, tar.bz2, tar.xz, tar.zst); options that a format
  cannot honor grey out instead of being faked, and
  Settings → Compression sets the default archive format (all eight). Settings
  persist to `%APPDATA%\RustRAR\config.toml` on Windows and
  `~/.config/rustrar/config.toml` elsewhere (or `rustrar.toml`
  next to the exe for portable mode); the password itself is never
  saved, only whether one was set.
- Context menu (installer): cascading **RustRAR** menu via
  `RustRARExt.dll`. By default it shows Open with RustRAR, Add to
  archive..., Add to RAR archive, the compress-and-email items, and
  Extract files... / Extract here / Extract each archive to
  separate folder / Extract to folder; Test archive, Convert
  archive... and Add to ZIP archive are opt-in (Settings, Context
  menu items). One registered CLSID
  serves every shell role — the IExplorerCommand cascade, the
  classic IShellExtInit + IContextMenu menu (shellex
  ContextMenuHandlers), drag-drop onto archives, and Archive /
  Comment property pages — through shellex handler keys on the
  archive ProgIds, all files and folders. No registry shell verbs
  are registered; install and uninstall both delete the stale
  flat/cascaded verbs, per-extension shellex keys, per-user hide
  keys and extra CLSIDs older versions wrote. Uninstall removes
  all of it. If the exe or DLL is locked (RustRAR
  running, Explorer holding the DLL) during install or uninstall,
  the locked file is renamed aside and deleted at reboot; if it
  cannot even be renamed, Setup/Uninstall stops before changing
  anything else instead of half-finishing. Note: the first-level
  Windows 11 menu only shows packaged (MSIX/sparse-package) commands,
  so unpackaged RustRAR appears in the classic menu / "Show more
  options" as a cascade.

Formats: ZIP (AES-256 password), 7z, RAR/RAR5 extraction via the
fully built-in native decoder (solid, encrypted, header-encrypted,
multi-volume, PPMd, delta/E8/E8E9/ARM/RGB/audio filters, comments,
redirection entries; the RAR codec is native, other formats use
the crates named in `Cargo.toml`),
TAR (+gz/bz2/xz/zst), single-stream gz/bz2/xz/zst.
Unpack-only legacy formats: CAB (including multi-cabinet
sets), ARJ (methods 0-4, garbled entries with a password,
multi-volume sets), LZH, UUE, compress (.Z), ISO 9660
(Joliet / Rock Ridge, interleaved files) and UDF (physical
and metadata partitions) are dispatched by format
detection for list/extract/test/info/hash in CLI and GUI;
update/delete/rename refuse clearly. CAB covers stored,
MSZIP, Quantum and LZX folders; LZH covers -lh0- to -lh7-.
A method without a decoder is a clear error, never silent
empty success.
Known legacy limits: on ISO images with both Joliet and
Rock Ridge trees the Joliet tree is listed (Rock Ridge
modes/symlinks apply when no Joliet tree is present);
hybrid ISO/UDF images list the ISO tree; UDF virtual
(VAT) and sparable partitions are refused with a clear
error. An ISO image must carry a primary volume descriptor
(a Joliet descriptor alone is refused), and a UDF image
must carry the standard volume recognition sequence.
Deflate64 (ZIP method 9) is also supported.
Detection limits: ZIP, 7z and RAR are recognized by
their header magic whatever the file is named (so JAR
and ZIPX open as the ZIP containers they are, and a 7z
payload under another extension still opens as 7z);
CAB, ARJ, LZH and Z likewise by header magic, and
ISO/UDF by their volume descriptor sequences. Plain
TAR is recognized by its `.tar` name, and a compressed
TAR is told from a single-stream file by the TAR name
(`.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz`,
`.txz`, `.tar.zst`, `.tzst`): a gzip-compressed TAR
named only `.gz` is read as a single GZ stream, not as
an archive of entries. A UUE entry is found by its
`begin` line within the first 64 KiB of the file
(1 MiB for `.uue`/`.uu` names). LZH decoding covers
`-lh0-` to `-lh7-`, directory entries (`-lhd-`) and
stored `-lz4-`; other recognized LZH methods are a
clear error, as are CAB folders other than stored,
MSZIP, Quantum and LZX and ARJ methods other than 0-4.
Create: ZIP, 7z, RAR5 (methods `-m0` store to `-m5` best, repeat-distance
tokens, `-md` dictionary 64k–64g declaring a 128 KiB–64 GiB window
(128 KiB–64 MiB benchmarked; Best mode searches an 8 MiB effective history,
including across parallel chunk and solid file boundaries, and
produces smaller large-corpus archives than the original — see
Benchmarks), solid `-s`/`-s=e`/`-s=<N>`
shared-dictionary chains; entries that do not shrink and `-ms` store
types stay stored and break a solid chain; compression filters
(delta/E8/E8E9/ARM, the RAR5 filter types) from `-m3` up, chosen
per 64 KiB segment and kept only when the filtered block encodes
smaller, disable with `RUSTAR_RAR_FILTERS=0`),
plain TAR and TAR.GZ/BZ2/XZ/ZST.
Repair rebuilds broken ZIPs from
local file headers even with a destroyed central directory.

## Recovery record

Plain-header single-volume RAR5 archives get the native recovery
record, preferred wherever the format carries one: `rustrar protect
<archive.rar> [percent]` (percent 0–1000, default 5; 0 removes it),
`-rr[N]` on create, or `rr[N]`/`ch -rr[N]`
writes the `RR` service block (Reed-Solomon parity over GF(2^16),
main-header protect flag + locator offset) before the end header,
the same structure other RAR tools repair from. `-qo` adds the
quick-open `QO` service block (cached headers + locator); a damaged
or mismatched quick-open record is ignored and listing falls back
to the local headers, never to cached entries that do not match
the archive. `-htb` stores BLAKE2sp file hashes instead of CRC32,
verified on test/extract. `repair`/`rc` rebuild damaged sectors
from the native record, including from a partially damaged record;
`rr0` removes it. The percent is a creation-time size hint: the
record geometry (parity sectors for protected sectors) is what
repair reports, and a percent that cannot be recovered from a
damaged record is not reported as if it were known.

Exact reconstruction writes `fixed.<name>` and salvage repair,
which rebuilds the entries that still decode into a new ZIP,
writes `rebuilt.<stem>.zip`; repair never overwrites its input,
and an explicit output naming the input is refused. Recovery-volume
reconstruction (`rc`) renames each damaged volume to `<name>.bad`
before rebuilding it, so damaged bytes are preserved; an existing
`.bad` file is never replaced.

`rustrar protect <archive.zip> [percent]` (percent 0–1000, default 5;
0 removes it) appends an
XOR-parity recovery record after the ZIP end-of-central-directory.
ZIP has no native recovery record, so this appended trailer is a
RustRAR extension: the original ZIP bytes are untouched and RustRAR
still opens the archive normally (other tools may warn about
trailing data). RAR4 and header-encrypted RAR5 archives use the
same trailer form, labeled as such with a warning when it is
written; a native record is not written inside encrypted headers.
Protecting an existing volume set is refused; recovery volumes
(`rv`/`rc`) cover sets. ZIP edits (add/update/delete/rename/
comment/lock) preserve a recovery trailer by re-protecting the
edited bytes at its percent, and refuse when a signature trailer
is present, since the edit would invalidate it; a failed edit
leaves the archive byte-identical.

Service-block edits on a header-encrypted archive (setting a
comment, adding or removing quick-open, removing a native recovery
record, locking) are refused with the archive unchanged, rather
than decrypting the headers, editing them plain, and re-encrypting.
Those settings can be chosen at creation time; a parity trailer on
a header-encrypted archive can still be added and removed, since
it sits outside the encrypted headers.

Trailer format: parity blocks, then per-block CRC32s, then a 64-byte
footer (magic `RUSTAR-RECOVERY!`, version, percent, original length,
block size, block count, parity count, trailer CRC). The archive is
split into blocks (512 B / 4 KiB / 16 KiB by size); block *i* belongs
to parity group *i mod num_parity*, and each parity block is the XOR
of its group. `rustrar repair` verifies block CRCs and rebuilds up
to one corrupted block per parity group exactly, so scattered damage
up to roughly the parity percentage is recoverable. Damage beyond
that falls back to local-header scanning.

`rustrar hash <archive>` prints the SHA-256 of each entry's
uncompressed contents plus a combined digest.

## Profiles, authenticity, estimate, view, wizard, threads

- `rustrar profile save|list|use|delete|rename|default|up|down
  [name]` — named settings snapshots stored in a `profiles`
  folder beside the config file; GUI has a profile dropdown.
  A profile snapshot carries settings only: saving one
  refuses if a secret would be copied into it.
- Settings import/export (GUI): a bundle file carries the core
  settings plus `[extra]` and `[favorites]` sections. A
  malformed bundle, an unknown section, or a file carrying a
  secret refuses whole, before anything is applied; if saving
  one part fails after another part was applied, the result is
  reported as partial rather than as success.
- `rustrar -p<password> sign <archive.zip>` appends an HMAC-SHA256
  authenticity trailer (key derived by PBKDF2-HMAC-SHA256 with a
  random per-signature salt; earlier unsalted trailers still verify);
  `verify` detects any modification or wrong password, and
  `unsign` removes the trailer after verifying it. The password
  may instead come from the `RUSTAR_PASSWORD` environment carrier
  (scrubbed from the environment at startup, so child processes
  never inherit it); `verify` and `unsign` take it the same way.
  Signed ZIPs still open normally in RustRAR, and signing stacks
  with the
  recovery record.
- `rustrar estimate <files...>` predicts ZIP size by deflating
  head/middle/tail samples; the GUI shows the estimate before create.
- `rustrar view <archive> <entry> [--open]` extracts one entry to a
  temp folder and prints its path; GUI double-click opens the file.
- GUI Wizard button: choose unpack, create or add, then the archive,
  then the destination folder (unpack) or archiving options
  (create/add).
- Creation and extraction run in parallel (`-mtN` / `--threads N`,
  default CPU cores up to 8, `1` = sequential): RAR/ZIP creation
  splits files and large-file chunks across workers, and non-solid
  RAR extraction parallelizes across entries (memory-capped by
  dictionary size, deterministic archive-order output). Solid
  archives are one dependent stream and stay sequential on extract;
  password/other ZIP methods and ZIP64-sized inputs fall back to
  the sequential writer.

- Full-path storage and restore: `-ep2` stores full paths without
  the drive/root, `-ep3` stores them including the drive (`C_`) and,
  used when extracting, restores entries to their original absolute
  locations (explicit opt-in; `..` still refused). The Add dialog's
  "Store full paths" and the Extract dialog's "Extract absolute
  paths" (with a trust confirmation) drive the same core.
- File-selection switches: `-x<mask>`/`-n<mask>` (incl. `@listfile`),
  `-sl`/`-sm` size and `-ta`/`-tb`/`-tn`/`-to` time filters apply
  when archiving, extracting, testing and listing
  (`l`/`v`/`lb`/`vb`/`lt`/`vt`/`la`/`va` show only matching
  entries, totals over what is shown; filtered `l` still
  CRC-verifies the whole ZIP). `-ap<path>`, `-ed` and `-tl` are
  archiving-only and refused elsewhere instead of ignored.
- File version control: `-ver[n]` keeps previous versions as
  `name;1`, `name;2`, ... when an archiving update replaces an
  entry or extraction overwrites an existing file (bare `-ver`
  keeps all, `-ver3` keeps at most 3). Refused with `-as`, volumes,
  `-so`, `-o-`/`-or`, and `-y` force-recreate of an existing
  archive, where it could not be honored.
- File times: `-ts[m,c,a][+,-,1]` selects which times are saved
  when archiving and restored when extracting (modification,
  creation, access; default modification only, `-ts` = all three,
  `-ts-` = none, `-tsa` adds access, `-tsm-` omits modification).
  ZIP stores creation/access in the extended-timestamp extra
  field, TAR in the GNU header fields, 7z and RAR5 in their native
  time records. `-tsp` preserves source files' access times while
  archiving. Creation-time restore is Windows-only, as in RAR.
- Delete after archiving: `-df` deletes archived sources, `-dr`
  sends them to the Recycle Bin (Windows shell; freedesktop Trash
  with `.trashinfo` on Unix) and `-dw` wipes them first (zero,
  0xFF and random overwrite passes, each flushed, then truncate
  and delete). `-dr`/`-dw` imply deletion like `-df`, also modify
  the `m`/`mf` move commands, and the last of the two wins.
  Sources are deleted only after verification that they landed in
  the archive. Wiping never follows a symlink (the link is
  unlinked, its target untouched) and a multiply-hard-linked file
  is unlinked with a warning instead of wiping data still
  reachable through its other names; emptied folders are removed
  plainly in every mode.
- Character set: `-sc<charset>[objects]` sets the encoding of
  list files (`@list`, `-x@`/`-n@`), comment files (`-z[file]`
  in, `cw` out) and the `-ilog` log: `u` = UTF-16 (BOM picks
  endianness, little-endian assumed), `f` = UTF-8, `a` = ANSI
  (CP1256 here; Persian yeh best-fits to Arabic yeh, as on
  Windows); objects `g`/`l`/`c`
  pick log/list/comment, none means all three, last switch wins
  per object (e.g. `-scul` reads a UTF-16 list file, `-scac`
  a CP1256 comment). OEM (`-sco`) and redirected-output (`r`)
  charsets are refused instead of approximated. Without `-sc`,
  list files keep the legacy UTF-8/CP1256/CP1252 decode and
  comment files stay strict UTF-8.
- Archive name generation: `-ag[format]` appends the current UTC
  date/time to the archive name when creating (`-ag+format` prepends
  it, `*` in the name is replaced, `NN` picks the first unused
  number; default format `YYYYMMDDHHMMSS`). The Backup tab's name
  mask (%Y %M %D %H %N %S) is applied by both GUIs.
- No end block: `-en` omits the RAR end-of-archive block when
  archiving or updating (readers stop at EOF on a block boundary).
  RAR only; refused with volumes, `-rr`, and `-z`, where trailing
  records depend on the end block.
- Volume pause: `-vp` pauses before writing each volume (Enter to
  continue, EOF aborts, `-y` skips the pause); requires `-v<size>`.
- Old volume naming: `-vn` names native RAR volumes `name.rar`,
  `name.r00`, `name.r01`, ... instead of `name.partN.rar` (same
  volume structure, old names); opening `name.rar` chains the set,
  opening a `.rNN` part points at the first.
- Done sound: `-isnd` plays the system sound when the operation
  finishes successfully (terminal bell on Unix).
- Archive attribute: `-ao` adds only files with the Windows Archive
  attribute set; `-ac` clears it on archived sources after success.
  Archiving only (refused with other commands), Windows only, refused
  loudly elsewhere.
- Shared files: `-dh` opens source files with full sharing
  (read/write/delete) on Windows so locked-open files can archive.
- NTFS compression: `-oc` sets the Compressed attribute on extracted
  files (Windows only, refused loudly elsewhere).
- Email: `-ieml[address]` opens the default mail client addressed
  with the archive name/path after archiving (attach the file).
- Solid by extension: `-se` groups solid blocks by file extension
  (like `-s=e`); it is not an extension filter — use `-n*.<ext>` to
  archive only files with a given extension, and `-se<ext>` refuses.
- Error output: `-ierr` sends all operation messages to stderr;
  product output (listings, hashes, printed file data) stays on
  stdout. (Email is `-ieml[address]`, above.)
- Background: `-ibck` runs the operation in a detached background
  process and returns immediately.
- Identical files: `-oi[0-4][:<minsize>]` saves later files whose
  content is identical to an earlier entry as references
  (hard-link entries) instead of storing the data again; mode 0
  and `-oi-` disable it, and the optional minimum size limits
  references to files at least that large. TAR and RAR only —
  ZIP/7z have no hard-link entries and refuse the switch.
  (Permissions are `-ow` for owner/group; see below.)
- NTFS streams: `-os` saves named alternate data streams as
  `file:stream` entries (ZIP/RAR) and restores them on extraction
  with `-os`. Windows only, refused loudly elsewhere; stream
  entries without `-os` stay refused as unsafe names.
- Owner/group: `-ow` saves the Unix uid/gid (ZIP 0x7875 extra,
  TAR header, RAR owner record) and restores it with chown on
  extraction; a chown failure is reported, never faked.
  ZIP/TAR/RAR only.
- SFX options: `--sfx-title=`, `--sfx-text=` (`\n` breaks),
  `--sfx-path=`, `--sfx-setup=`, `--sfx-silent`,
  `--sfx-overwrite=ask|overwrite|skip`, `--sfx-license=` with
  `--sfx-license-title=`, repeatable
  `--sfx-shortcut=D|P|T|S,src[,folder,description,name,icon]`,
  `--sfx-icon=<file.ico>`, `--sfx-tempmode[=<question>,<title>]`
  and `--sfx-format=zip|rar` store a classic SFX script
  (Title/Text/License/Path/Setup/Silent/Overwrite/TempMode/
  Shortcut/Icon) in the payload comment. The payload is RAR by
  default or ZIP with `--sfx-format=zip` / `-afzip`; `s` converts
  an existing ZIP or RAR archive and `s-` copies the plain
  payload out beside it, leaving the SFX original untouched.
  Running the SFX shows a flat themed dialog on Windows (license
  first, then destination with Browse) and a console prompt
  elsewhere; Silent skips every prompt. TempMode extracts to a
  temp folder, runs Setup there and deletes the folder.
  Shortcuts are real .lnk files on Windows (Desktop, Start
  Menu/Programs, Startup, Start Menu) and symlinks in the
  matching user folders elsewhere. Icon replaces the stub icon
  on Windows and is the default shortcut icon elsewhere. The
  same options are in the GUI: Advanced tab "SFX options..."
  (payload format follows Archive format) and Convert archive
  to SFX, prefilled from a script already in the archive.

## Building and testing

You need a stable Rust toolchain. On Windows the GUI is native
Win32 and the Explorer extension is a separate DLL crate; on
other platforms the same binary builds with the fallback GUI and
the shell crate is an empty stub.

```sh
cargo build --release --locked                    # rustrar(.exe)
cargo build --release --locked -p rustrar-shell   # RustRARExt.dll (Windows)
```

Tests drive switches through process-global environment
variables, so the unit suite runs serially:

```sh
cargo test --release --locked -- --test-threads=1
cargo test --release --locked -p rustrar-shell -- --test-threads=1
bash tests/crosscheck.sh ./target/release/rustrar
```

The cross-check needs independent readers on PATH (7-Zip with
its RAR codec, libarchive/bsdtar, unar; on Ubuntu:
`7zip 7zip-rar libarchive-tools unar`). Its rarpar leg only runs
where rarpar is installed locally — rarpar is not in the Ubuntu
archives, so that leg skips (and says so) in CI and is covered
there by the `.rev` spec-conformance unit test instead.

CI is not per-push: every workflow (build, benchmark,
large-benchmark, decoder-oracle and release-assets) is
manually dispatched (`workflow_dispatch`) only. A green badge
therefore means the last dispatched run passed, not that every
commit was built by CI. Every action a workflow uses is
pinned by commit SHA, and token permissions are granted per
job at the least level that job needs: read-only for build,
benchmark and oracle jobs, and in release-assets only the
final publish job holds `contents: write`, after a read-only
prepare job has verified the assets. Release assets are
published only from a successful build run whose commit the
release tag points at and whose built version matches the
tag, with each asset's contents (including every shipped
binary's architecture and version resource, and the Source
archive's manifest) bound to that version, and an existing
release asset is never replaced with different bytes.

## License

MIT — see `LICENSE`. Free for everyone, forever. The vendored
sevenz-rust under `vendor/` is Apache-2.0 (see `NOTICE`).

Interoperability is oracle-checked both ways against the original
archiver in the decoder-oracle workflow (most recent recorded run:
442 pass / 0 fail / 24 documented skips: methods,
solid, encryption, header encryption, volumes, recovery, comments,
SFX, Unicode names, hostile names, corruption negatives, and
append/update/rename/delete mutation, with byte-identical tree
comparison), and cross-checked against independent readers
(7-Zip, libarchive, unar) by `tests/crosscheck.sh`, which the
manually dispatched CI build runs on Ubuntu: RustRAR RAR
(compressed, solid, stored, and native multi-volume
`stem.partN.rar`), ZIP and 7z archives with Persian names must
extract byte-identical in those tools, and their ZIP/7z archives
must extract byte-identical in RustRAR. Where rarpar is installed
locally, the same script also checks that rarpar rebuilds a
deleted volume from RustRAR `.rev` files with no renaming; that
leg is local-only, as noted above. Known limits: bsdtar does not
open sibling RAR volumes by itself (the cross-check feeds it the
concatenated volume stream, which it extracts byte-identical;
7-Zip, unar, rarpar and RustRAR chain partN sets from part1), and
unar 1.10.1 fails one compressed-RAR corpus file that the other
readers extract byte-identical, which the script reports as an
unar decoder limit rather than a failure.

Version 10.8.49.
