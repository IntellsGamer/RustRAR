# RustRAR

Personal clean-room archiver in Rust. Behavior surface modeled on the
WinRAR 7.30 evaluation copy analyzed with REA + Ghidra; all code original.

## Use
- GUI: run `rustrar.exe`, or double-click an archive after installing.
- CLI: `rustrar l|x|e|a|t <archive> ...`
- Context menu (installer): Open with RustRAR, Extract Here,
  Extract to folder, Add to ZIP archive.

Formats: ZIP, 7z, TAR (+gz/bz2/xz/zst), single-stream gz/bz2/xz/zst.
RAR extraction pending a pure-Rust decoder.
