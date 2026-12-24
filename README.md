# RustRAR

> **⚠️ DISCLAIMER**: This repository is **NOT** intended to bypass, abuse, or violate GitHub Actions Terms of Service. The Windows remote-access workflow in this repository is designed **SOLELY** for legitimate development purposes including:
>
> - Interactive debugging and troubleshooting of Windows-specific build failures
> - Compiling projects that require GUI interaction or manual intervention
> - Testing complex Windows applications that cannot be fully automated
> - Validating build scripts and configurations when remote desktop access is needed for diagnosis
> - Quick prototyping and experimentation on Windows environments
>
> **You should stop the VM at any time when your work is finished using the `Cancel Workflow` button in the running Actions, or else there is a risky chance of your account suspension due to abuse of free GitHub compute.**
>
> This tool is meant to be used **responsibly** for development workflows where automated CI/CD pipelines alone are insufficient. The author does not condone or support any misuse of GitHub Actions resources.

Archive manager for ZIP, 7z, RAR, TAR and single-stream formats.
Graphical shell and console commands follow the familiar RAR-style
conventions, under RustRAR's name throughout: window titles, About,
installer, shortcuts, context menu, file associations and binary
version metadata all identify the product as RustRAR.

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
  `-0`..`-9` compression level (0 = store), `-f`/`--force` overwrite,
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
  Scan, Repair and Convert buttons. Settings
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

Formats: ZIP (AES-256 password), 7z, RAR/RAR5 extraction via UnRAR 7.30,
TAR (+gz/bz2/xz/zst), single-stream gz/bz2/xz/zst.
Create: ZIP, 7z, RAR5 (methods `-m0` store to `-m5` best, repeat-distance
tokens, dictionary up to 16 MiB via `-md`, solid `-s`/`-s=e`/`-s=<N>`
shared-dictionary chains; entries that do not shrink and `-ms` store
types stay stored and break a solid chain; compression filters
(delta/E8/E8E9/ARM, the RAR5 filter types) from `-m3` up, chosen
per 256 KiB segment and kept only when the filtered block encodes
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
may warn about trailing data). RAR4, header-encrypted and volume
RAR archives keep this trailer form, labeled as such.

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
- ZIP creation compresses entries in parallel (`--threads N`,
  default CPU cores up to 8, `1` = sequential). Password/other
  methods and ZIP64-sized inputs fall back to the sequential writer.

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
- Old volume naming: `-vn` names RAR volumes `name.rar`, `name.r00`,
  `name.r01`, ... as byte-split parts instead of native
  `name.partN.rar` volumes; opening `name.rar` reassembles the
  set, opening a `.rNN` part points at the first.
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
  Shortcut/Icon) in the payload comment. The payload is ZIP by
  default or RAR with `--sfx-format=rar` / `-afrar`; `s` converts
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

## License and assets

RustRAR's source code is MIT-licensed; see `LICENSE` (also installed
and shipped in the portable package). The version is single-sourced
from `Cargo.toml`: the exe/DLL version resources, the installer and
this README all derive from or are checked against it in CI.

`assets/` holds the 103 artwork files referenced by the code, build
or installer: the 100 toolbar PNGs (20 buttons x 5 sizes), the banner
and logo PNGs, and `rustrar.ico`. The artwork stays as-is; the MIT
license covers RustRAR's source code, not that artwork. Product names
and branding
text say RustRAR throughout. The vendored UnRAR source under
`vendor/` keeps its own license and attribution.

Interoperability is cross-checked against independent readers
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

Version 10.4.2.
