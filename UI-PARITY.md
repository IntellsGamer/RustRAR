# UI parity map — classic archive-manager layout -> RustRAR

Rule: layout follows the classic archive-manager conventions, logic
and function implementation is Rust, and all product names/branding
text say RustRAR. Layout, captions, dimensions and behavior were
measured from the classic original for interoperability (clean-room
style: measurements and observed behavior, no copied code).

## Artwork provenance

All artwork shipped in `assets/` is original to this project. The
toolbar PNGs (20 buttons x 5 sizes), banner and logo were drawn as
new artwork for this project; the small icon and `rustrar.ico` are
likewise original. File names keep the classic
resource-id scheme (`PNG_<id><size>_1033.png`) purely so the size
sets stay easy to map. No extracted or third-party artwork is
distributed. Same subjects (books, folder, clipboard, trash,
magnifier) are functional conventions, drawn from scratch.

## Current state (10.8.x)

- Native Win32 GUI on Windows (`src/win32.rs`), light + dark theme;
  egui is the non-Windows fallback only.
- RAR creation is real: `create_rar5()` writes native RAR5 archives
  (store + compressed, solid, volumes, recovery record). The Add
  dialog's RAR format option creates RAR, not a ZIP payload.
- RAR extraction/listing uses the built-in native decoder; the
  encoder is an independent Rust implementation. No third-party
  RAR code is included.
- Screenshot evidence comes from the manually dispatched CI build
  workflow: its Windows job installs the app and captures the main
  window and dialogs in light and dark theme into the
  `gui-evidence/` artifact. That capture step is evidence, not a
  gate; the hard checks are the separate GUI drive steps and the
  native shell-extension invoke test, which exercise the context
  menu through COM rather than by right-clicking in Explorer.
- Add dialog formats are RAR/ZIP/7z/TAR with a TAR subtype dropdown
  (see element map); Settings default format covers all eight.
- Legacy CAB/ARJ/LZH/UUE/Z/ISO/UDF are dispatched by format
  detection (`Format::Legacy`) for list/extract/test/info/hash in
  CLI and both GUIs, unpack-only; Deflate64 is wired for ZIP
  method 9.

## Historical resource survey (early development, not shipped)

Early layout work surveyed the classic resource layout (menu/dialog
template dimensions, string ids, icon id mapping). That survey
informed the measurements below; none of those resources ship in
the product.

| Type | Count | Notes |
|---|---|---|
| PNG | 111 surveyed, 104 shipped | toolbar artwork ids 1001-1195 (20 buttons x 5 sizes 24x18..128x96), banner 101, logo 112, plus the project logo and its small variant shipped; banner 102, logo 111/113, icon 121-123, small 131-133 surveyed only |
| dialog | 83 | DLGTEMPLATEEX, named (GETARC, GETEXTRPATH, CONFIG*, ABOUTRARDLG, ...) |
| string | 120 blocks | 619 strings parsed |
| icon | 46 | RT_ICON images |
| group_icon | 6 | ids 101-106 |
| accel | 6 | CMTACC/ERRACC/FILEACC/... |
| menu | 2 | MAIN_MENU (2914 B), VIEW_MENU (564 B) |
| cursor/group_cursor | 3 | |
| version/manifest | 2 | |

## Element map

| Element | Original source | Port |
|---|---|---|
| Menu bar | MAIN_MENU resource | Exact popups File/Commands/Tools/Favorites/Options/Help, exact captions, order, accelerators, separators, submenus (Change drive, Import and export, File list, Folder tree, Themes, Name encoding). Unimplemented items shown disabled-or-status, never removed. |
| Toolbar | PNG ids 1003/1073/1163/1143/1043/1083/1193/1133... (48x36 set) | Regenerated original artwork embedded via include_bytes, decoded PNG -> imagelist (Win32) / egui texture (fallback). Default buttons Add/Extract To/Test/View/Delete/Find/Wizard/Info. Labels string table 180-199, tooltips 140-161. Button 64x58, icon 48x36, label 12px, hot #E5F3FF/#99D1FF, disabled gray tint. Icon id mapping verified visually: 100 Add, 101 Benchmark, 102 Comment, 103 Convert, 104 Delete, 105 Exit, 106 Extract, 107 Extract To, 108 Find, 109 Info, 110 Lock, 111 Print, 112 Protect, 113 Repair, 114 View, 115 SFX, 116 Test, 117 Help, 118 VirusScan, 119 Wizard. |
| App/window icon | PNG 112 (130x130) | eframe viewport icon. Title "RustRAR" / "<archive> - RustRAR". |
| Address bar | main window layout, string 170 "Up one level" | Up button + drive/archive icon + editable combo with persisted dropdown history, backslash archive path. |
| File list columns | strings 120-132, FILELISTCOLUMNS dialog | Ten columns Name/Size/Packed/Type/Modified/Created/Accessed/Attributes/Checksum/Path, separate inside/outside sets, header drag reorder, header right-click column chooser (active set), widths/order/visibility persisted, selection/focus/scroll preserved on same-location refresh (sort/F5), thousands separators, right-aligned Size/Packed, header #F5F6F7, row 21px, selection #CCE8FF black text (Win32 ListView), white rows. |
| Folder tree | Options > Folder tree | SysTreeView32 with icons, expandable disk (subfolders lazy-populated on expand) / archive nodes, splitter (width persisted), selection syncs list, Ctrl+T toggles. |
| Menu hints/accelerators | strings 140-161, MENUACC/LISTACC/FILEACC | Original mnemonics, contextual enablement (incl. Paste only with clipboard files), status-bar hover hints, toolbar + Up-button tooltips (TTN_GETDISPINFOW), F3 Find, Shift+Del, Ctrl+PgUp/PgDn, Alt+Left/Right history, Ctrl+\ root, Ctrl+1..0 favorites, Tab cycle. |
| Status bar | strings 280-288 | "Selected: %s bytes in %d files" / "Total: %s bytes in %d files", right packed/total numbers. |
| Add dialog | GETARC template 288x200 du, tabs GETARC/GETARCADV/GETARCBACKUP/GETARCCMT/GETARCFILES/GETARCOPT/GETARCTIME | "Archive name and parameters", tab strip General/Advanced/Options/Files/Backup/Time/Comment, Archive name + Browse..., Profiles..., Archive format RAR/ZIP/7z/TAR radios (2x2) with TAR subtype dropdown (tar/tar.gz/tar.bz2/tar.xz/tar.zst, enabled only for TAR; filename extension follows live; format-incompatible options grey out and uncheck rather than faking), Compression method Store/Fastest/Fast/Normal/Good/Best, Dictionary size, Split to volumes, Update mode, Archiving options group (Delete files after archiving / Create SFX archive / Create solid archive / Add recovery record / Test archived files / Lock archive), Set password..., OK/Cancel/Help. Options wired to create/protect/lock/test/delete. Settings > Compression carries the matching Default archive format combo (all eight formats, persisted). |
| Extract dialog | GETEXTRPATH 340x230 du + ADV/OPT tabs | "Extraction path and options", Destination path label verbatim, Display/New folder, Update mode radios, Overwrite mode radios (Ask/Overwrite/Skip/Rename verbatim), Miscellaneous (Keep broken files / Display files in Explorer), Save settings, OK/Cancel/Help. |
| Settings | CONFIGCOMPRESSION/PATHS/LIST/VIEWER/INTEGRATION/INTERFACE/SECURITY/SYSTEM templates 309 du | 8 original pages (no General), template coordinates/mnemonics/defaults, Integration 18 association checkboxes (+TGZ following TAR = 19 registered), Toggle all, user extensions, shell group; last-used page reopened. |
| Wizard | WIZARDCMD/ARC/EXTR/ADDOPT 276x140/147 du | 4 branching pages (Unpack: archive→folder; Create/Add: archive→options), bitmap 43x40, instruction text, per-page captions, Back/Next/Finish/Cancel grouped right. |
| Find | FINDDLG 218x74 du | Title "Find", "Find:" label, Find/Cancel. |
| About | ABOUTRARDLG 310x210 du | Title "About RustRAR", banner PNG 101 (256x64), icon, "RustRAR", version, Copyright 2026 RustRAR contributors, MIT note, OK/License/Acknowledgments/Home page buttons. Home page is the RustRAR repository. |
| Font | dialog templates "MS Shell Dlg 2" 8pt | 12px proportional (Segoe UI 9pt equivalent at 96dpi), square corners (Win32), chrome #F0F0F0. |
| CLI usage | console strings | "RustRAR <version> Copyright (c) 2026 RustRAR contributors", "Usage: rar <command> -<switch 1> -<switch N> <archive> <files...>", <Commands> a/c/ch/cw/d/e/f/i/k/l/m/p/r/rc/rn/rr/rv/s/t/u/v/x descriptions, <Switches>. |

## Remaining deltas (honest)

- egui fallback (non-Windows) rendering differs from Win32: no native
  ListView header sort arrow, menu checkmarks/radio glyphs, dialog
  group-box etching, or ClearType text. The Windows build is native
  Win32 and does not have these deltas.
- Settings keys are all consumed by the GUI/core (paths, file
  list incl. NTFS colors, viewer variants, shortcuts,
  MOTW/prohibited types, dictionary extraction cap, interface
  incl. lock toolbars/reuse window/progress bar styles/taskbar
  progress, security, logging, large memory pages);
  `wizard_settings::INERT_SETTINGS` is empty.
- File-list row icons are Explorer shell icons on Windows.
- Themes, favorites organize, and settings import/export are
  wired in both front ends; a menu item with no logic yet would
  report status rather than fake success.
- Legacy unpack-only formats (CAB, ARJ, LZH, UUE, .Z, ISO, UDF)
  open for list/extract/test; mutation is refused.
- Visual verification: CI dialog screenshots (light + dark) from
  the manually dispatched build workflow, the hard GUI drive
  steps in the same workflow, and manual review of the captures
  before release.

## Native Win32 GUI
Windows GUI is native Win32 (src/win32.rs): real menu/ToolbarWindow32/ListView/status bar, Segoe UI 9pt, shell icons, dialog-unit dialogs all tabs working, HiDPI PNG size sets. egui remains non-Windows fallback only. RAR creation writes real RAR5 (store and compressed, solid, volumes, recovery record, header encryption with `-hp`).
