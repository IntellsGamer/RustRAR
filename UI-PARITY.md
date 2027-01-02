# UI parity — classic archive-manager layout, RustRAR implementation

The layout follows the classic archive-manager conventions users
already know — menus, dialogs, toolbar, captions, dimensions and
behavior measured from observed behavior for interoperability,
clean-room style: measurements and behavior, no copied code. All
logic is Rust, and all product names and branding text say
RustRAR.

## Artwork provenance

All artwork shipped in `assets/` is original to this project: the
toolbar button sets, banner, logo and icons were drawn as new
artwork. Subjects such as books, a folder, a clipboard and a
magnifier are functional conventions, drawn from scratch. No
extracted or third-party artwork is distributed.

## Current state

- Native Win32 GUI on Windows (`src/win32.rs`), light and dark
  theme: real menu, toolbar, list view and status bar, shell
  icons, dialog-unit dialogs with all tabs working, HiDPI image
  size sets. The egui front end is the non-Windows fallback only.
- Menu bar with the classic File/Commands/Tools/Favorites/
  Options/Help popups, captions, order, accelerators and
  submenus; an item with no logic yet reports status rather
  than faking success.
- Toolbar with the default Add/Extract To/Test/View/Delete/
  Find/Wizard/Info buttons, labels and tooltips; address bar
  with editable combo and persisted history; folder tree with
  lazy-populated disk and archive nodes; ten-column file list
  (Name/Size/Packed/Type/Modified/Created/Accessed/Attributes/
  Checksum/Path) with separate inside/outside sets, reorder,
  column chooser and persisted widths, order and visibility.
- Add dialog ("Archive name and parameters") with General/
  Advanced/Options/Files/Backup/Time/Comment tabs, RAR/ZIP/7z/
  TAR format radios and a TAR subtype dropdown; options a
  format cannot honor grey out instead of being faked. Settings
  carries the matching default-format choice (all eight
  formats) across its eight pages. Extract dialog, Wizard,
  Find and About follow the same classic layout and wording.
- RAR creation is real: native RAR5 archives (store and
  compressed, solid, volumes, recovery record, header
  encryption with `-hp`), written by an independent Rust
  encoder; extraction and listing use the built-in native
  decoder. No third-party RAR code is included.
- Legacy CAB/ARJ/LZH/UUE/Z/ISO/UDF are dispatched by format
  detection for list/extract/test/info/hash in CLI and both
  GUIs, unpack-only; Deflate64 is wired for ZIP method 9.
  Detection is by header magic or volume descriptors for
  those and for ZIP/7z/RAR, while plain TAR is recognized
  by its `.tar` name and a compressed TAR by a TAR name
  (`.tar.gz`, `.tgz` and the like), so a gzip TAR named
  only `.gz` reads as a single stream.
- Screenshot evidence comes from the manually dispatched CI
  build workflow: its Windows job installs the app and captures
  the main window and dialogs in light and dark theme. That
  capture step is evidence, not a gate; the hard checks are the
  separate GUI drive steps and the native shell-extension
  invoke test, which exercise the context menu through COM
  rather than by right-clicking in Explorer.

## Remaining deltas

- The egui fallback (non-Windows) rendering differs from
  Win32: no native list-view header sort arrow, menu
  checkmarks or radio glyphs, dialog group-box etching, or
  ClearType text. The Windows build is native Win32 and does
  not have these deltas.
- File-list row icons are Explorer shell icons on Windows.
- Legacy unpack-only formats (CAB, ARJ, LZH, UUE, .Z, ISO,
  UDF) open for list/extract/test; mutation is refused.
- Visual verification is the CI dialog screenshots (light and
  dark) from the manually dispatched build workflow, the hard
  GUI drive steps in the same workflow, and manual review of
  the captures before release.
