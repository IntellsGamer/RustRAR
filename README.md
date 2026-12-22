# RustRAR

Personal clean-room archiver in Rust. Behavior surface modeled on the
WinRAR 7.30 evaluation copy analyzed with REA + Ghidra; all code original.

## Use
- GUI: run `rustrar.exe`, or double-click an archive after installing.
- CLI: `rustrar l|x|e|a|t <archive> ...`, plus `repair`, `convert`,
  `comment`, `split`/`join`, `sfx`, `bench`, `info`, `d` delete,
  `rn` rename, `u` update, `f` freshen, `find`, `cat`, `config`.
  Options: `-p<password>` (ZIP AES-256, 7z AES-256; tar refuses),
  `-0`..`-9` compression level (0 = store), `-f`/`--force` overwrite.
- GUI: archive manager with folder navigation (double-click, Up,
  breadcrumb), search filter, selection totals, drag-and-drop
  open/create, Ctrl+O/Ctrl+E, password field, compression level
  slider, overwrite toggle, Repair and Convert buttons. Settings
  persist to `~/.config/rustrar/config.toml` (or `rustrar.toml`
  next to the exe for portable mode); the password itself is never
  saved, only whether one was set.
- Context menu (installer): Open with RustRAR, Extract Here,
  Extract to folder, Add to ZIP archive.

Formats: ZIP (AES-256 password), 7z, RAR/RAR5 extraction via UnRAR 7.30,
TAR (+gz/bz2/xz/zst), single-stream gz/bz2/xz/zst.
Create: ZIP, 7z, TAR.GZ/BZ2/XZ/ZST. Repair rebuilds broken ZIPs from
local file headers even with a destroyed central directory.

Version 0.5.0.
