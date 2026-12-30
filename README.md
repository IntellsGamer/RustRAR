<div align="center">

<img src="assets/rustrar-logo.png" alt="RustRAR logo" width="220">

# RustRAR

### The familiar archive manager, rebuilt in Rust — free, open source, and faster.

**No trial. No nag screens. No license fee. Ever.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-10.8.28-orange.svg)](https://github.com/IntellsGamer/RustRAR/releases/latest)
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

It creates and extracts **RAR, ZIP, 7z, TAR** and single-stream formats
(GZ, BZ2, XZ, ZST and more), claims your archive file associations on install,
and puts the classic cascaded **RustRAR** submenu back in Explorer's
right-click menu. If you can use the archiver you've used for twenty years,
you already know RustRAR — except this one is **free for everyone, forever**,
and in our benchmarks it archives and extracts faster than the original
in most cases — see the honest numbers below, including the ones it
loses.

> RustRAR is an independent, clean-room implementation. It is not affiliated
> with, endorsed by, or derived from the code of any other archiver. All
> artwork is original to this project (see [License](#license)).

## Download

> ⚠️ **Warning: versions older than 10.8.28 are unstable — do not use
> them.** They contain known bugs that are fixed in current releases.
> Only the latest release is supported; always download that one.

<div align="center">

| | |
|---|---|
| **Installer** (recommended) | [RustRAR-10.8.28-Setup.exe](https://github.com/IntellsGamer/RustRAR/releases/download/v10.8.28/RustRAR-10.8.28-Setup.exe) |
| **Portable** (no install) | [RustRAR-10.8.28-Portable.zip](https://github.com/IntellsGamer/RustRAR/releases/download/v10.8.28/RustRAR-10.8.28-Portable.zip) |
| **Source** | [RustRAR-10.8.28-Source.zip](https://github.com/IntellsGamer/RustRAR/releases/download/v10.8.28/RustRAR-10.8.28-Source.zip) |
| **All releases** | [github.com/IntellsGamer/RustRAR/releases](https://github.com/IntellsGamer/RustRAR/releases) |

</div>

The installer registers RustRAR in "Open with" and **Settings → Default
apps** for ZIP, 7z, RAR, TAR, TGZ, GZ, BZ2, XZ and ZST, adds the Explorer
context-menu cascade, and claims archive defaults outright when you select
the file-associations component. Windows 11 may still show its one-time
"How do you want to open this file?" picker the first time — pick
**RustRAR → Always** once and double-clicking archives just works from then on.

## What's new in 10.8.28

- **Multi-cabinet CAB sets.** Opening any cabinet of a set
  follows the prev/next cabinet links; a folder split
  across cabinets decodes as one stream, and a missing
  neighbour is named in the error for just the entries
  continued into it.
- **ARJ garble, volumes, and real method 4.** Password-
  garbled entries decrypt with `-p` (wrong password is a
  clear password error), files split across `.arj`/`.a01`
  volumes merge into one entry, and method 4 now uses its
  actual bit-level coding instead of the methods 1-3
  Huffman grammar.
- **Interleaved ISO 9660 files** extract correctly,
  honouring the interleave unit/gap sizes.
- **UDF images** list, test and extract (physical and
  metadata partitions, inline data, symlinks); hybrid
  ISO/UDF images keep the ISO 9660 tree. Virtual (VAT)
  and sparable partitions refuse clearly.
- **RAR authenticity signatures are reported, not
  silently skipped.** An AV signature in a RAR4 archive
  warns that verification is not supported and the
  contents are unverified. RAR 1.3/1.4 archives are
  rejected as explicitly unsupported.

## What's new in 10.8.27

- **Stale recovery volumes are cleaned up with the set.**
  Recreating or shrinking a volume set now also removes old
  `.rev` recovery volumes in every naming (`stem.partN.rev`
  and `stem[N].rev`), so repair can never rebuild from parity
  that belongs to a previous set.
- **Comments work on header-encrypted archives.** Setting a
  comment on an `-hp` archive decrypts the headers, applies
  the comment and re-encrypts, instead of splicing a plain
  comment block into encrypted headers. A wrong password
  refuses and leaves the archive untouched.
- **Owner/group parity for RAR.** `-ow` now saves and
  restores Unix uid/gid in RAR archives (owner extra record),
  matching ZIP and TAR; listing and quick-open report the
  stored ids.
- **Dictionaries past 4 GiB.** `-md` sizes up to 64 GiB are
  declared in the archive header and the Add dialog offers
  them; archives declaring dictionaries up to 64 GiB open and
  extract, with the retained window growing only with decoded
  output.

## What's new in 10.8.26

- **Legacy RAR filters decode correctly.** The Itanium
  executable filter now uses the right instruction templates
  and sign handling, and the custom filter virtual machine
  fixes its stack push/pop, arithmetic shift, value wrapping,
  register exchange and carry-flag behaviour. Full-archive
  test fixtures cover these paths end to end.
- **PPMd restart accounting fixed.** The PPMd sub-allocator
  now accounts correctly across model restarts, with tests
  covering the restart path.
- **Quick-open data is rebuilt per volume part.** Multi-volume
  archives get quick-open records with true locator offsets
  for each part, instead of offsets that only made sense for
  a single file. Volume sets no longer carry quick-open
  entries where they cannot be honoured, combining quick-open
  with volume creation is refused with a pointer to the
  `ch -qo` route for adding it afterwards, and
  header-encrypted archives refuse quick-open honestly
  instead of writing records that could not be used.

## What's new in 10.8.25

- **The last seven inert Settings keys now work.** Maximum
  dictionary size for extraction refuses oversized archives
  before anything is written (the declared dictionary is also
  shown in archive Info); NTFS color scheme paints compressed
  disk entries blue and encrypted green; Lock toolbars removes
  toolbar customization/Alt+drag rearrange; Reuse window
  forwards a second launch's archive to the existing window;
  Windows progress bars switches between the native themed bar
  and the built-in paint; Taskbar progress bar mirrors
  operation progress onto the taskbar button; Use large memory
  pages backs the decoder window with large pages when the
  privilege and memory allow, falling back silently otherwise.
  No persisted Settings key is inert anymore.

## What's new in 10.8.24

- **Settings that were saved but did nothing now work.** Paths,
  file-list display, viewer, integration shortcuts, history,
  sounds, comment display, always-on-top, title paths, wipe
  mode, virus-scanner proposal and log-size limits are wired
  to real behaviour; the few still without a consumer are
  documented as known limits.
- **Theme accent paints the chrome.** An installed theme's
  accent colour now drives progress, header, toolbar,
  selection, status bar, tabs, buttons and checkboxes, with
  contrast-checked tints; no accent means the previous look.
- **Dark confirmation dialogs fixed and driven in CI.**
  Clicking No or Cancel in a dark Yes/No or Yes/No/Cancel
  dialog no longer acts as Yes; CI screenshots and clicks
  through those dialogs and the archive Info dialog.

## What's new in 10.8.23

- **Exit codes cannot be injected by filenames.** Typed error
  classes now cover open/create/read/delete producers, real OS
  errors classify by kind, and the message-wording fallback
  strips quoted and path-like tokens first, so a missing
  `fixed.rec-corrupt.rar` exits 6 (open), not 13 (bad archive),
  and `overwrite-already-exists.rar` cannot fake rc9 wording.
- **Recovery percent flip.** When the recovery-record percent
  byte itself is damaged on a small archive, several percents
  reproduce the same parity count; repair now picks the centre
  of that interval and recovers protected bytes, parity records
  and archive id byte-identically (exact percent recovery when
  the geometry makes it unique, as before).

## What's new in 10.8.22

- **Shell registration matches the original shape.** One COM
  class answers the classic context menu
  (`ContextMenuHandlers` on all files, folders, shortcuts and
  the archive ProgIds), right-drag, drop-onto-archive and
  Properties pages; there are no registry shell verbs.
  Cascaded menus off inserts the items flat, from the handler.
  ProgIds are `RustRAR`, `RustRAR.ZIP` and `RustRAR.REV`;
  "New archive" templates are real empty archives. The
  Windows 11 first-level menu comes from the sparse package
  verb on all files and folders.
## What's new in 10.8.21

- **Typed exit codes.** Errors now carry their exit class
  (password 11, no-match 10, checksum 3, bad archive 13, usage
  7, …) instead of being guessed from message wording.
  Wrong-password, no-matching-entry and corrupt-archive test
  failures previously exited 7; aggregated test/extract
  failures preserve the first failure's class and cause, and
  ZIP/7z library errors are mapped by variant.
- **Delete keeps protection.** Deleting or renaming entries in
  a recovery-record/quick-open RAR regenerates those blocks
  over the rebuilt archive; a parity trailer is re-protected,
  and a signature trailer that cannot survive the edit warns
  loudly (exit 1) instead of vanishing silently.
- **Recovery-record self-repair.** A damaged byte inside the
  recovery record itself is now reported as such and the
  record is regenerated in the repaired copy — never reported
  as "intact" with the damaged record copied across. Rebuilt
  sectors are CRC-verified before patching.

## What's new in 10.8.20

- **Theme packages.** Organize themes now has Install/Remove:
  pick a theme package (a `.zip` containing `theme.txt`, or a
  plain theme `.txt`) and it is validated and installed under
  `config/themes`; selecting it applies its light/dark base,
  background/foreground colors and toolbar size set. Invalid
  packages (unknown keys, bad colors) are refused with the
  reason, and nothing outside `theme.txt` is read from a package.
- **Settings that act.** Prohibited file types (Settings >
  Security) now refuse user extraction before anything is
  written, and Mark-of-the-Web stamping applies
  `Zone.Identifier` to extracted files of the configured types.
  Internal repack/convert extraction is not blocked by these
  user settings.
- **Exit codes.** A successful run that emitted a warning now
  exits 1, like the original, instead of 0; the full exit-code
  matrix (fatal, write, open, usage, memory, create, no-match,
  password, read, bad archive, delete, limit, stopped) is
  covered by tests.
- **Recovery-volume repair proof.** Corrupt (same-size) and
  truncated volume parts now have byte-exact reconstruction
  tests for both RAR `.rev` sets and generic split sets, and
  generic reconstruction verifies each rebuilt volume's CRC
  before replacing anything.

## What's new in 10.8.19

- **Small SFX stub for ZIP payloads.** Self-extracting ZIP
  archives now prepend a small dedicated stub instead of the
  whole RustRAR executable, so a small payload is no longer
  mostly stub. The stub honors the SFX script (title, text,
  license, extraction path, run-after, silent mode, overwrite
  mode, TempMode). RAR payloads, encrypted entries, other
  compression methods, links and shortcut scripts keep the
  full-executable stub, so nothing loses a feature.
- **Help search.** The Help topics dialog has a search box:
  topics filter live through a keyword index over titles,
  keywords and body text.
- **Windows 11 menu packaging.** The sparse MSIX package for
  the first-level Explorer context menu is now packed on every
  CI build (unsigned) so packaging breakage is caught early;
  signing options are documented in `msix/README.md`. The
  installer does not register it yet.

## What's new in 10.8.18

- **Legacy decoder fixtures deepened.** CAB LZX now has
  byte-exact fixture coverage for aligned-offset blocks,
  extended match lengths, all three repeat-offset slots,
  Intel E8 call translation, the largest (21-bit) window and
  folders split across data blocks. ARJ methods 2–4 are
  covered with multi-block streams (dictionary persisting
  across block boundaries), matches at the full 64 KiB window
  edge, extended headers and Unix modes. ISO 9660 coverage
  adds combined Joliet + Rock Ridge images, Rock Ridge
  continuation areas (split long names, modes), `../` and
  absolute symlink targets, and directories spanning multiple
  sectors. Invalid LZX window sizes and block types fail with
  clear errors.

## What's new in 10.8.17

- **Legacy decoders completed.** CAB Quantum (adaptive
  arithmetic coding, all window sizes) and the old LZH methods
  -lh1- (dynamic Huffman), -lh2- (dynamic Huffman with a
  growing position tree) and -lh3- (early static-Huffman
  blocks) now extract instead of refusing. That closes the
  last unpack-only decoder gaps; CAB now covers stored,
  MSZIP, Quantum and LZX, and LZH covers -lh0- to -lh7-.
- **Folder launch browses.** Launching RustRAR with a folder
  path opens the main window browsing that folder.

## What's new in 10.8.16

- **Context "Add to archive..." fixed.** On a multi-selection it
  tried to open the first selected file (an .exe/.msi installer)
  as an archive, errored "unknown archive format", and left the
  main window open in Explorer's working directory. Shell add
  actions now show only the Add dialog, seed it with every
  selected file, and exit when the dialog closes.
- **Progress dialog moves again.** Direct "Add to name.rar" only
  advanced the elapsed timer and showed `--%` for processed and
  ratio, because creation never set a progress total. Creation
  now counts unpacked input bytes across RAR/ZIP/7z/TAR and
  reports a real compression ratio.
- **Dialog OK buttons work.** The dialog framework cleared its
  result while destroying the window after OK, so confirming
  the Add dialog (and other dialogs) silently acted as Cancel.
- **Add flow is drive-tested in CI.** The workflow now clicks
  through context Add and main-window Add (file picker included)
  and asserts the archive is actually created.

## What's new in 10.8.15

- **Context menu fix.** Explorer context menu items could do
  nothing when clicked because spawning the app used a
  breakaway-from-job flag Explorer can deny. Spawn now retries
  without it and resolves the executable through registry
  fallbacks.
- **Best compression is faster and smaller.** On the ~550 MiB
  benchmark corpus, Best mode now beats the original archiver on
  both archive time and archive size in every measured
  configuration (see [Benchmarks](#benchmarks)). Parallel and solid
  encoding now search across chunk and file boundaries instead of
  restarting with an empty history.
- **Archive update modes** in the Add dialog and core: add and
  replace, add and update newer files, freshen existing files only,
  and synchronize (delete archive entries whose files are gone),
  across RAR, ZIP, 7z and TAR.
- **Compression profiles**: save named snapshots of the Add-dialog
  options, pick a default profile that is pre-selected for new
  archives, organize profiles (rename, reorder, set or clear the
  default), and select one from the command line with `-cp<name>`;
  `-cfg-` ignores the saved default for one run.
- **Settings now take effect everywhere**: the Settings pages
  (Compression, Paths, File list, Viewer, Integration, Interface,
  Security, System) are wired to their consumers, and
  import/export round-trips the full configuration, favorites
  included.
- **Legacy formats open directly**: CAB, ARJ, LZH, UUE, compress
  (.Z) and ISO archives are detected by content and can be listed,
  tested and extracted (unpack-only). Unsupported legacy variants
  fail with a clear error instead of silently doing nothing.
- Command-line switches that previously parsed but did nothing now
  either work or report a clear unsupported error.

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

Measured head-to-head against the original archiver in CI on the same
runner, same files, same settings. Lower is better. Every benchmark
cell archives, extracts, and then verifies every extracted file
byte-for-byte (SHA-256) — a fast wrong answer fails the run. The
current matrix is **72 cells, 0 failures**.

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
- 🦀 **Written in Rust**, memory-safe by construction, single small binary.

## Features

| | |
|---|---|
| **Formats** | Create/extract RAR, ZIP, 7z, TAR (plain/GZ/BZ2/XZ/ZST — all in the Add dialog, TAR subtype dropdown included); extract single-stream GZ, BZ2, XZ, ZST. Unpack-only legacy CAB/ARJ/LZH/UUE/Z/ISO list/extract/test — see Formats below |
| **Native RAR decoder** | Fully built-in RAR/RAR5 decoding — solid, encrypted, header-encrypted, volumes, PPMd, filters, comments. No third-party RAR code |
| **Familiar UI** | Same menus, toolbar, dialogs, mnemonics and accelerators — native Win32, light + dark |
| **Explorer integration** | Cascaded right-click submenu: Open / Extract files… / Extract here / Extract to folder |
| **Compression** | Store → Best, solid archives, dictionary sizes up to 64 MiB declared window (`-md`), multithreaded create and extract (`-mt`), profiles |
| **Parallel extraction** | Non-solid archives extract across cores (capped at 8, memory-capped by dictionary); solid stays sequential, as it must |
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

Exit codes follow the classic convention (`0` success, `6` missing archive,
`7` unknown command, …), so existing scripts keep working.

## Join us ⭐

RustRAR is built in the open and moving fast — new releases land
constantly, every dialog screenshot-tested in CI, and interoperability
is byte-checked both ways against the original archiver: a
**442-pass / 0-fail** oracle matrix (24 documented skips where the
original console tool cannot read a format at all) covering
solid/encrypted/header-encrypted/volume/recovery/comment/SFX
combinations, hostile names, corruption and wrong-password
negatives, and mutation commands — original creates, RustRAR
extracts; RustRAR creates, original extracts; trees compared
byte-for-byte.

- ⭐ **Star the repo** so more people find a free, faster alternative.
- 🐛 **Found a bug or a weird archive?** Open an issue — hostile test
  files are especially welcome.
- 🔧 **Want to contribute?** The codebase is plain Rust, CI builds
  everything, and the CLI/GUI/format layers are cleanly separated.
- 📣 **Tell a friend** who's still clicking through trial dialogs.

The familiar archive manager, rebuilt in Rust. Free for everyone, forever.

---

## Use
- GUI: run `rustrar.exe`. After installing, RustRAR is registered in
  "Open with" and Settings > Default apps for ZIP, 7z, RAR, TAR, TGZ,
  GZ, BZ2, XZ and ZST; pick it there once and double-clicking those
  archives opens RustRAR. The installer only claims an extension's
  default handler where it has none — it never overrides an existing
  default or your per-user choice. Uninstall removes the registration
  and clears any extension default still pointing at RustRAR, so no
  dangling ProgId is left behind.
- CLI: `rustrar l|x|e|a|t <archive> ...`, plus `repair`, `protect`,
  `hash`, `convert`, `comment`, `split`/`join`, `sfx`, `bench`, `info`,
  `d` delete, `rn` rename, `u` update, `f` freshen, `find`, `cat`, `config`,
  `scan` (run configured `scan_cmd` per extracted file, `%f` = path),
  `lock`/`unlock` (ZIP comment marker; modification commands refuse).
  Password manager: `passwords list|add <name>|delete <name>|change-master`
  stores named archive passwords in an encrypted vault beside the
  config (PBKDF2-HMAC-SHA256 + AES-256-CBC + HMAC, master password
  from `RUSTAR_MASTER_PASSWORD` or stdin, saved password from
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
  persist to `~/.config/rustrar/config.toml` (or `rustrar.toml`
  next to the exe for portable mode); the password itself is never
  saved, only whether one was set.
- Context menu (installer): cascading **RustRAR** menu via
  `RustRARExt.dll` (IExplorerCommand, the Windows 11 command model):
  Open with RustRAR, Extract Here, Extract to folder, Test archive,
  Add to ZIP archive. Registered as an ExplorerCommandHandler verb on
  the same archive extensions as the file associations (ZIP, 7z, RAR,
  TAR, TGZ, GZ, BZ2, XZ, ZST), all files and folders; flat Open /
  Extract Here / Extract to folder / Add to ZIP verbs are registered
  alongside as a fallback if the DLL cannot load. There is no shellex
  ContextMenuHandlers registration (the DLL implements
  IExplorerCommand, not IContextMenu); install and uninstall both
  delete the legacy ContextMenuHandlers keys older versions wrote.
  Uninstall removes all of it. If the exe or DLL is locked (RustRAR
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
redirection entries; no third-party RAR code anywhere in the tree),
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
error.
Deflate64 (ZIP method 9) is also supported.
Create: ZIP, 7z, RAR5 (methods `-m0` store to `-m5` best, repeat-distance
tokens, dictionary declared up to 64 MiB via `-md` (128 KiB–64 MiB
benchmarked; Best mode searches an 8 MiB effective history,
including across parallel chunk and solid file boundaries, and
produces smaller large-corpus archives than the original — see
Benchmarks), solid `-s`/`-s=e`/`-s=<N>`
shared-dictionary chains; entries that do not shrink and `-ms` store
types stay stored and break a solid chain; compression filters
(delta/E8/E8E9/ARM, the RAR5 filter types) from `-m3` up, chosen
per 64 KiB segment and kept only when the filtered block encodes
smaller, disable with `RUSTAR_RAR_FILTERS=0`),
TAR.GZ/BZ2/XZ/ZST.
Repair rebuilds broken ZIPs from
local file headers even with a destroyed central directory.

## Recovery record

RAR5 archives get the native recovery record: `rustrar protect
<archive.rar> [percent]`, `-rr[N]` on create, or `rr[N]`/`ch -rr[N]`
writes the `RR` service block (Reed-Solomon parity over GF(2^16),
main-header protect flag + locator offset) before the end header,
the same structure other RAR tools repair from. `-qo` adds the
quick-open `QO` service block (cached headers + locator) that
listing and extraction use; `-htb` stores BLAKE2sp file hashes
instead of CRC32, verified on test/extract. `repair`/`rc` rebuild
damaged sectors from the native record, including from a partially
damaged record; `rr0` removes it.

`rustrar protect <archive.zip> [percent]` (default 5%) appends an
XOR-parity recovery record after the ZIP end-of-central-directory,
RustRAR-style. The original ZIP bytes are untouched; RustRAR treats the
record as a trailer and still opens the archive normally (other tools
may warn about trailing data). RAR4 archives keep this trailer form,
labeled as such; header-encrypted and multi-volume RAR5 sets carry
the native record and recovery volumes like plain sets.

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

## Profiles, authenticity, estimate, view, wizard, threads (0.8)

- `rustrar profile save|list|use|delete [name]` — named settings
  snapshots stored beside the config file; GUI has a profile dropdown.
- `rustrar -p<password> sign <archive.zip>` appends an HMAC-SHA256
  authenticity trailer (key derived by 100k iterated SHA-256);
  `verify` detects any modification or wrong password. Signed ZIPs
  still open normally in RustRAR, and signing stacks with the
  recovery record.
- `rustrar estimate <files...>` predicts ZIP size by deflating
  head/middle/tail samples; the GUI shows the estimate before create.
- `rustrar view <archive> <entry> [--open]` extracts one entry to a
  temp folder and prints its path; GUI double-click opens the file.
- GUI Wizard button: 3-step create flow (files, options + estimate,
  output).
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
  Windows only, refused loudly elsewhere.
- Shared files: `-dh` opens source files with full sharing
  (read/write/delete) on Windows so locked-open files can archive.
- NTFS compression: `-oc` sets the Compressed attribute on extracted
  files (Windows only, refused loudly elsewhere).
- Email: `-ieml[address]` opens the default mail client addressed
  with the archive name/path after archiving (attach the file).
- Extension filter: `-se<ext>` archives only files with that
  extension (`-setxt;md` for several).
- Error email: `-ierr[address]` opens the mail client with the error
  log when an operation fails.
- Background: `-ibck` runs the operation in a detached background
  process and returns immediately.
- Security info: `-oi[0-4]` saves file permissions on archiving and
  restores them on extraction.
- NTFS streams: `-os` saves named alternate data streams as
  `file:stream` entries (ZIP/RAR) and restores them on extraction
  with `-os`. Windows only, refused loudly elsewhere; stream
  entries without `-os` stay refused as unsafe names.
- Owner/group: `-ow` saves the Unix uid/gid (ZIP 0x7875 extra,
  TAR header) and restores it with chown on extraction; a chown
  failure is reported, never faked. ZIP/TAR only.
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
  an existing ZIP or RAR archive and `s-` removes the stub.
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

## License

MIT — see `LICENSE`. Free for everyone, forever. The vendored
sevenz-rust under `vendor/` is Apache-2.0 (see `NOTICE`).

Interoperability is oracle-checked both ways against the original
archiver in CI (442 pass / 0 fail / 24 documented skips: methods,
solid, encryption, header encryption, volumes, recovery, comments,
SFX, Unicode names, hostile names, corruption negatives, and
append/update/rename/delete mutation, with byte-identical tree
comparison), and cross-checked against independent readers
(7-Zip, libarchive, unar, rarpar) by `tests/crosscheck.sh`, which
CI runs on Ubuntu: RustRAR RAR (compressed, solid, stored, and
native multi-volume `stem.partN.rar`), ZIP and 7z archives with
Persian names must extract byte-identical in those tools, their
ZIP/7z archives must extract byte-identical in RustRAR, and
rarpar must rebuild a deleted volume from RustRAR `.rev` files
with no renaming. Known limit: bsdtar does not open sibling RAR
volumes by itself (the cross-check feeds it the concatenated
volume stream, which it extracts byte-identical; 7-Zip, unar,
rarpar and RustRAR chain partN sets from part1).

Version 10.8.28.
