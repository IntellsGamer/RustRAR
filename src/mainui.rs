//! Platform-independent main-window logic: file-list columns (inside /
//! outside archives), address history, folder-tree shape, menu
//! enablement, hover hints and accelerators. The Win32 layer in
//! win32.rs renders this; keeping the decisions here makes them
//! unit-testable off Windows. Behavior follows the measured original
//! (original FILELISTCOLUMNS / MAIN_MENU layout /
//! MENUACC / LISTACC / FILEACC / strings 120-132, 140-161).

/// The ten file-list columns, in original order (strings 120-132).
/// Index 8 is "Checksum" (CRC32 value shown); 9 is the flat-view path.
pub const COLUMNS: [&str; 10] = [
    "Name", "Size", "Packed", "Type", "Modified", "Created", "Accessed",
    "Attributes", "Checksum", "Path",
];
pub const COL_NAME: usize = 0;
pub const COL_SIZE: usize = 1;
pub const COL_PACKED: usize = 2;
pub const COL_TYPE: usize = 3;
pub const COL_MODIFIED: usize = 4;
pub const COL_CREATED: usize = 5;
pub const COL_ACCESSED: usize = 6;
pub const COL_ATTRIBUTES: usize = 7;
pub const COL_CHECKSUM: usize = 8;
pub const COL_PATH: usize = 9;

/// Default widths at 96 dpi (unscaled; the Win32 layer scales).
pub const DEFAULT_WIDTHS: [i32; 10] =
    [260, 90, 90, 130, 130, 130, 130, 80, 90, 220];
/// Default visibility: Name/Size/Type/Modified, as before.
pub const DEFAULT_VISIBLE: [bool; 10] = [
    true, true, false, true, true, false, false, false, false, false,
];

/// One column set (inside or outside archives): visibility, widths
/// and display order, each indexed by column id except `order`, which
/// lists column ids in display sequence (LVM_SETCOLUMNORDERARRAY).
#[derive(Clone, PartialEq, Debug)]
pub struct ColumnSet {
    pub visible: [bool; 10],
    pub widths: [i32; 10],
    pub order: [usize; 10],
}

impl Default for ColumnSet {
    fn default() -> Self {
        ColumnSet {
            visible: DEFAULT_VISIBLE,
            widths: DEFAULT_WIDTHS,
            order: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        }
    }
}

impl ColumnSet {
    /// Parse the persisted triple. Any malformed piece falls back to
    /// its default independently; Name is always visible, widths are
    /// clamped to a usable range, order must be a permutation.
    pub fn parse(visible: Option<&str>, widths: Option<&str>, order: Option<&str>) -> Self {
        let mut set = ColumnSet::default();
        if let Some(v) = visible {
            for (i, c) in v.chars().take(10).enumerate() {
                set.visible[i] = c != '0';
            }
        }
        if let Some(w) = widths {
            for (i, part) in w.split(',').take(10).enumerate() {
                if let Ok(n) = part.trim().parse::<i32>() {
                    set.widths[i] = n.clamp(24, 1200);
                }
            }
        }
        if let Some(o) = order {
            let parsed: Vec<usize> = o
                .split(',')
                .filter_map(|p| p.trim().parse::<usize>().ok())
                .collect();
            if is_permutation(&parsed) {
                set.order.copy_from_slice(&parsed);
            }
        }
        set.visible[COL_NAME] = true;
        set
    }

    /// Migrate the legacy single 6-column visibility string
    /// (Name,Size,Packed,Type,Modified,CRC32) into a 10-column set;
    /// CRC32 becomes Checksum.
    pub fn from_legacy_visible(saved: &str) -> Self {
        let mut set = ColumnSet::default();
        let legacy = [
            COL_NAME, COL_SIZE, COL_PACKED, COL_TYPE, COL_MODIFIED, COL_CHECKSUM,
        ];
        for (i, c) in saved.chars().take(6).enumerate() {
            set.visible[legacy[i]] = c != '0';
        }
        set.visible[COL_NAME] = true;
        set
    }

    pub fn encode_visible(&self) -> String {
        self.visible.iter().map(|v| if *v { '1' } else { '0' }).collect()
    }
    pub fn encode_widths(&self) -> String {
        join_nums(&self.widths)
    }
    pub fn encode_order(&self) -> String {
        join_nums(&self.order)
    }

    /// Adopt a display order read back from the header after a drag.
    /// Returns false (keeping the old order) if it is not a
    /// permutation of the ten columns.
    pub fn adopt_order(&mut self, order: &[usize]) -> bool {
        if is_permutation(order) {
            self.order.copy_from_slice(order);
            true
        } else {
            false
        }
    }
}

fn is_permutation(order: &[usize]) -> bool {
    if order.len() != 10 {
        return false;
    }
    let mut seen = [false; 10];
    for &c in order {
        if c >= 10 || seen[c] {
            return false;
        }
        seen[c] = true;
    }
    true
}

fn join_nums<T: std::fmt::Display>(nums: &[T]) -> String {
    nums.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")
}

/// Attributes column text: DOS letters (R H S A D) when the archive /
/// disk carries them, else the unix mode as rwxrwxrwx. `dos` is the
/// raw attribute bits when known (0 = unknown).
pub fn attributes_text(is_dir: bool, mode: u32, dos: u32) -> String {
    if dos != 0 {
        let mut s = String::new();
        for (bit, ch) in [
            (0x01, 'R'), (0x02, 'H'), (0x04, 'S'), (0x20, 'A'), (0x10, 'D'),
        ] {
            if dos & bit != 0 {
                s.push(ch);
            }
        }
        return s;
    }
    if mode != 0 {
        let mut s = String::with_capacity(10);
        s.push(if is_dir { 'd' } else { '-' });
        for (bit, ch) in [
            (0o400, 'r'), (0o200, 'w'), (0o100, 'x'),
            (0o040, 'r'), (0o020, 'w'), (0o010, 'x'),
            (0o004, 'r'), (0o002, 'w'), (0o001, 'x'),
        ] {
            s.push(if mode & bit != 0 { ch } else { '-' });
        }
        return s;
    }
    if is_dir { "D".into() } else { String::new() }
}

/// Make row identity keys unique by appending an occurrence count,
/// so duplicate archive entries (same name twice) stay distinct rows
/// for selection preservation across a refresh.
pub fn disambiguate_keys(base: Vec<String>) -> Vec<String> {
    let mut seen: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    base.into_iter()
        .map(|k| {
            let n = seen.entry(k.clone()).or_insert(0);
            let out = format!("{k}#{n}");
            *n += 1;
            out
        })
        .collect()
}

/// Map a pre-refresh selection (row keys) onto post-refresh rows.
/// Returns (selected indices, focused index); keys that vanished
/// (deleted/renamed rows) simply drop out.
pub fn restore_selection(
    old_selected: &[String],
    old_focused: Option<&str>,
    new_keys: &[String],
) -> (Vec<usize>, Option<usize>) {
    let selected: Vec<usize> = new_keys
        .iter()
        .enumerate()
        .filter(|(_, k)| old_selected.iter().any(|o| o == *k))
        .map(|(i, _)| i)
        .collect();
    let focused = old_focused
        .and_then(|f| new_keys.iter().position(|k| k == f));
    (selected, focused)
}

/// ShowWindow command that undoes a temporary hide without
/// changing the window state the user left it in. SW_SHOWNORMAL
/// (1) would un-maximize a maximized window and un-minimize a
/// minimized one; SW_SHOW (5) redisplays at the current size and
/// position, and SW_SHOWMINNOACTIVE (7) puts a minimized window
/// back minimized without stealing focus.
pub fn reshow_command(iconic: bool) -> i32 {
    if iconic {
        7 // SW_SHOWMINNOACTIVE
    } else {
        5 // SW_SHOW
    }
}

/// ShowWindow command that brings an existing window forward on
/// request (a forwarded second launch): a minimized window is
/// restored to the state it was minimized from (SW_RESTORE, 9,
/// which returns a maximize-then-minimize window to maximized),
/// any other window is shown as-is (SW_SHOW, 5) so a maximized
/// window stays maximized. SW_SHOWNORMAL would shrink it.
pub fn activate_show_command(iconic: bool) -> i32 {
    if iconic {
        9 // SW_RESTORE
    } else {
        5 // SW_SHOW
    }
}

/// Wrapped line count of a message-box text at roughly
/// 52 characters per line, the dark dialog's measure. The
/// dark box caps its height, so a text needing more lines
/// than the cap must go to the native box instead: an
/// error the user cannot read in full (the tail of a long
/// path, the actual failure after a preamble) is worse
/// than a light box in a dark theme.
pub fn msg_box_wrapped_lines(text: &str) -> usize {
    // Display width, not character count: wide (CJK,
    // fullwidth, emoji) glyphs take two cells and a tab
    // advances to the next multiple of eight, so counting
    // characters under-measures exactly the long paths
    // and CJK names that then clip.
    fn width(line: &str) -> usize {
        let mut cells = 0usize;
        for c in line.chars() {
            cells += match c {
                '\t' => 8 - (cells % 8),
                c if ('\u{1100}'..='\u{115f}').contains(&c)
                    || ('\u{2e80}'..='\u{a4cf}').contains(&c)
                    || ('\u{ac00}'..='\u{d7a3}').contains(&c)
                    || ('\u{f900}'..='\u{faff}').contains(&c)
                    || ('\u{fe30}'..='\u{fe6f}').contains(&c)
                    || ('\u{ff00}'..='\u{ff60}').contains(&c)
                    || ('\u{ffe0}'..='\u{ffe6}').contains(&c)
                    || ('\u{1f300}'..='\u{1f64f}').contains(&c)
                    || ('\u{1f900}'..='\u{1f9ff}').contains(&c)
                    || ('\u{20000}'..='\u{3fffd}').contains(&c) =>
                {
                    2
                }
                c if c.is_control() => 0,
                _ => 1,
            };
        }
        cells
    }
    text.lines()
        .map(|line| width(line).div_ceil(52).max(1))
        .sum::<usize>()
        .max(1)
}

/// Whether the themed dark message box can show the whole
/// text within its height cap. A NUL in the text or
/// caption truncates the native string conversion, so
/// such a box goes native instead of showing a prefix
/// as if it were the whole error.
pub fn dark_msg_box_fits(text: &str) -> bool {
    !text.contains('\0') && msg_box_wrapped_lines(text) <= 18
}

/// Whether the dark box can show caption and text whole:
/// the caption shares the fixed dialog width, so a long
/// caption clips there even when the text fits.
pub fn dark_msg_box_fits_captioned(caption: &str, text: &str) -> bool {
    dark_msg_box_fits(text)
        && !caption.contains('\0')
        && msg_box_wrapped_lines(caption) <= 1
        && caption.chars().count() <= 52
}

/// Address-bar history: most recent first, deduplicated
/// case-insensitively (Windows paths), capped.
pub fn push_address_history(history: &mut Vec<String>, entry: &str, cap: usize) {
    let entry = entry.trim();
    if entry.is_empty() {
        return;
    }
    history.retain(|h| !h.eq_ignore_ascii_case(entry));
    history.insert(0, entry.to_string());
    history.truncate(cap.max(1));
}

/// One folder-tree node: display label, raw value (disk path or
/// archive dir with trailing slash, "" = archive root), depth.
#[derive(Clone, PartialEq, Debug)]
pub struct TreeNode {
    pub label: String,
    pub value: String,
    pub depth: usize,
}

/// Archive folder tree nodes in parent-before-child order from entry
/// names ("a/b/c.txt" yields a/, a/b/). Root node first.
pub fn archive_tree_nodes(root_label: &str, entry_names: &[String]) -> Vec<TreeNode> {
    let mut dirs: Vec<String> = Vec::new();
    for name in entry_names {
        let mut acc = String::new();
        for part in name.trim_end_matches('/').split('/') {
            if part.is_empty() {
                continue;
            }
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            let with_slash = format!("{acc}/");
            if name.starts_with(&with_slash) && !dirs.contains(&with_slash) {
                dirs.push(with_slash);
            }
        }
    }
    dirs.sort();
    let mut out = vec![TreeNode {
        label: root_label.to_string(),
        value: String::new(),
        depth: 0,
    }];
    for dir in dirs {
        let depth = dir.matches('/').count();
        let label = dir
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_string();
        out.push(TreeNode { label, value: dir, depth });
    }
    out
}

/// Disk folder tree: each drive root, with the current folder's
/// ancestor chain expanded under its drive so selection can sync.
/// `ancestors` is root-to-leaf (e.g. ["C:\\", "C:\\Users", ...]).
pub fn disk_tree_nodes(drives: &[String], ancestors: &[String]) -> Vec<TreeNode> {
    let mut out = Vec::new();
    for drive in drives {
        out.push(TreeNode { label: drive.clone(), value: drive.clone(), depth: 0 });
        if ancestors.first().map(|a| a.eq_ignore_ascii_case(drive)).unwrap_or(false) {
            for (i, anc) in ancestors.iter().enumerate().skip(1) {
                let label = anc
                    .trim_end_matches('\\')
                    .rsplit('\\')
                    .next()
                    .unwrap_or(anc)
                    .to_string();
                out.push(TreeNode { label, value: anc.clone(), depth: i });
            }
        }
    }
    out
}

/// What the main window currently holds, for menu/toolbar enablement.
#[derive(Clone, Copy, Default)]
pub struct UiState {
    pub has_archive: bool,
    pub has_selection: bool,
    pub clipboard_has_files: bool,
    pub rows: usize,
}

/// Commands whose enablement is contextual. Names match the Win32
/// command ids symbolically so the mapping stays in one place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cmd {
    SaveCopy, Close, CopyFiles, PasteFiles, CopyNames, SelectAll,
    SelectGroup, DeselectGroup, InvertSelection, Add, ExtractTo, Test,
    View, Delete, Rename, Print, ExtractHere, Comment, Protect, Lock,
    Wizard, Scan, Convert, Repair, Sfx, Find, Info, Report, Benchmark,
    FavAdd,
}

/// Enablement per the original: archive-only commands grey without an
/// archive, selection commands grey without a selection, Paste only
/// with clipboard files, Add/FavAdd/Wizard/Find/Benchmark always
/// available (they act on disk / start fresh), Convert/Repair work
/// on disk archives too so they stay enabled.
pub fn cmd_enabled(cmd: Cmd, s: UiState) -> bool {
    use Cmd::*;
    match cmd {
        SaveCopy | Close | ExtractTo | Test | ExtractHere | Comment
        | Protect | Lock | Scan | Sfx | Info | Report => s.has_archive,
        CopyFiles | CopyNames | View | Delete | Rename | Print => {
            s.has_selection
        }
        PasteFiles => s.clipboard_has_files,
        SelectAll | SelectGroup | DeselectGroup | InvertSelection => {
            s.rows > 0
        }
        Add | Wizard | Convert | Repair | Find | Benchmark | FavAdd => true,
    }
}

/// Status-bar hint shown while a menu item is hovered (strings
/// 140-161 plus the obvious captions for the rest).
pub fn menu_hint(cmd: Cmd) -> &'static str {
    use Cmd::*;
    match cmd {
        Add => "Add files to archive",
        View => "View file",
        Delete => "Delete files",
        Repair => "Repair damaged archive",
        ExtractHere => "Extract without confirmation",
        ExtractTo => "Extract files",
        Test => "Test archived files",
        Comment => "Add archive comment",
        Protect => "Protect archive from damage",
        Lock => "Prevent archive modifications",
        Sfx => "Convert archive to self-extracting",
        Info => "Show information",
        Wizard => "Wizard interface for novice users",
        Find => "Find files and archives",
        Convert => "Convert archives to other format",
        Scan => "Scan archive for viruses",
        Report => "Generate report",
        Benchmark => "Benchmark compression speed",
        Print => "Print file",
        SaveCopy => "Save archive copy as",
        Close => "Close archive",
        CopyFiles => "Copy files to clipboard",
        PasteFiles => "Paste files from clipboard",
        CopyNames => "Copy full names to clipboard",
        SelectAll => "Select all",
        SelectGroup => "Select group",
        DeselectGroup => "Deselect group",
        InvertSelection => "Invert selection",
        Rename => "Rename file",
        FavAdd => "Add to favorites",
    }
}

/// Accelerator actions beyond plain menu commands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accel {
    Cmd(Cmd),
    Open,
    ChangeDrive,
    SetPassword,
    Settings,
    FlatView,
    ViewLog,
    FavAdd,
    TreeToggle,
    EncodingCycle,
    Exit,
    DeletePermanent,
    Parent,
    EnterFolder,
    Root,
    HistoryBack,
    HistoryForward,
    Favorite(usize),
    TabCycle,
}

/// Map a key press to an accelerator (MENUACC / LISTACC / FILEACC).
/// `vk` is the virtual-key code; letters/digits are their ASCII codes.
/// Returns None when the key is not an accelerator (normal typing,
/// list navigation, Alt+mnemonic menu access must fall through).
pub fn accelerator(vk: u16, ctrl: bool, alt: bool, shift: bool) -> Option<Accel> {
    let vk = u8::try_from(vk).ok()?;
    const VK_DELETE: u8 = 0x2E;
    const VK_F3: u8 = 0x72;
    const VK_TAB: u8 = 0x09;
    const VK_PRIOR: u8 = 0x21; // PgUp
    const VK_NEXT: u8 = 0x22; // PgDn
    const VK_LEFT: u8 = 0x25;
    const VK_UP: u8 = 0x26;
    const VK_RIGHT: u8 = 0x27;
    const VK_BACK: u8 = 0x08;
    const VK_INSERT: u8 = 0x2D;
    if alt && !ctrl {
        return match vk {
            VK_LEFT => Some(Accel::HistoryBack),
            VK_RIGHT => Some(Accel::HistoryForward),
            VK_UP => Some(Accel::Parent),
            b'A' => Some(Accel::Cmd(Cmd::Add)),
            b'E' => Some(Accel::Cmd(Cmd::ExtractTo)),
            b'T' => Some(Accel::Cmd(Cmd::Test)),
            b'V' => Some(Accel::Cmd(Cmd::View)),
            b'W' => Some(Accel::Cmd(Cmd::ExtractHere)),
            b'M' => Some(Accel::Cmd(Cmd::Comment)),
            b'P' => Some(Accel::Cmd(Cmd::Protect)),
            b'L' => Some(Accel::Cmd(Cmd::Lock)),
            b'D' => Some(Accel::Cmd(Cmd::Scan)),
            b'Q' => Some(Accel::Cmd(Cmd::Convert)),
            b'R' => Some(Accel::Cmd(Cmd::Repair)),
            b'X' => Some(Accel::Cmd(Cmd::Sfx)),
            b'I' => Some(Accel::Cmd(Cmd::Info)),
            b'G' => Some(Accel::Cmd(Cmd::Report)),
            b'B' => Some(Accel::Cmd(Cmd::Benchmark)),
            _ => None,
        };
    }
    if ctrl && !alt {
        return match vk {
            VK_PRIOR => Some(Accel::Parent),
            VK_NEXT => Some(Accel::EnterFolder),
            0xDC => Some(Accel::Root), // Ctrl+\
            VK_INSERT => Some(if shift {
                Accel::Cmd(Cmd::PasteFiles)
            } else {
                Accel::Cmd(Cmd::CopyFiles)
            }),
            b'1'..=b'9' => Some(Accel::Favorite((vk - b'1') as usize)),
            b'0' => Some(Accel::Favorite(9)),
            b'O' => Some(Accel::Open),
            b'D' => Some(Accel::ChangeDrive),
            b'P' => Some(Accel::SetPassword),
            b'C' => Some(Accel::Cmd(Cmd::CopyFiles)),
            b'V' => Some(Accel::Cmd(Cmd::PasteFiles)),
            b'A' => Some(Accel::Cmd(Cmd::SelectAll)),
            b'F' => Some(Accel::FavAdd),
            b'S' => Some(Accel::Settings),
            b'H' => Some(Accel::FlatView),
            b'L' => Some(Accel::ViewLog),
            b'I' => Some(Accel::Cmd(Cmd::Print)),
            b'T' => Some(Accel::TreeToggle),
            b'E' => Some(Accel::EncodingCycle),
            b'W' => Some(Accel::Cmd(Cmd::Close)),
            _ => None,
        };
    }
    if !ctrl && !alt {
        return match vk {
            VK_DELETE if shift => Some(Accel::DeletePermanent),
            VK_DELETE => Some(Accel::Cmd(Cmd::Delete)),
            VK_F3 => Some(Accel::Cmd(Cmd::Find)),
            VK_BACK => Some(Accel::Parent),
            VK_TAB => Some(Accel::TabCycle),
            _ => None,
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_set_roundtrip_and_fallbacks() {
        let mut set = ColumnSet::default();
        set.visible[COL_CREATED] = true;
        set.widths[COL_NAME] = 333;
        set.order = [9, 8, 7, 6, 5, 4, 3, 2, 1, 0];
        let back = ColumnSet::parse(
            Some(&set.encode_visible()),
            Some(&set.encode_widths()),
            Some(&set.encode_order()),
        );
        assert_eq!(set, back);
        // Garbage pieces fall back independently; Name forced visible,
        // widths clamped, non-permutation order rejected.
        let bad = ColumnSet::parse(Some("0000000000"), Some("1,99999,x"), Some("1,1,2"));
        assert!(bad.visible[COL_NAME]);
        assert_eq!(bad.widths[0], 24);
        assert_eq!(bad.widths[1], 1200);
        assert_eq!(bad.order, ColumnSet::default().order);
        assert!(!bad.clone().adopt_order(&[0, 0, 1, 2, 3, 4, 5, 6, 7, 8]));
    }

    #[test]
    fn legacy_visible_migration() {
        // Legacy: Name,Size,Packed,Type,Modified,CRC32 = 111011
        let set = ColumnSet::from_legacy_visible("111011");
        assert!(set.visible[COL_PACKED]);
        assert!(!set.visible[COL_TYPE]);
        assert!(set.visible[COL_CHECKSUM]);
        assert!(!set.visible[COL_CREATED]);
    }

    #[test]
    fn attributes_letters() {
        assert_eq!(attributes_text(false, 0, 0x21), "RA");
        assert_eq!(attributes_text(true, 0o40755, 0), "drwxr-xr-x");
        assert_eq!(attributes_text(true, 0, 0), "D");
        assert_eq!(attributes_text(false, 0, 0), "");
    }

    #[test]
    fn selection_restore_by_identity() {
        let old = disambiguate_keys(vec![
            "a.txt".into(), "b.txt".into(), "a.txt".into(),
        ]);
        // Sorted differently after refresh; second a.txt deleted.
        let new = disambiguate_keys(vec!["b.txt".into(), "a.txt".into()]);
        let (sel, foc) = restore_selection(
            &[old[1].clone(), old[2].clone()],
            Some(&old[1]),
            &new,
        );
        assert_eq!(sel, [0]);
        assert_eq!(foc, Some(0));
        let (sel, foc) = restore_selection(&old, Some("gone#0"), &new);
        assert_eq!(sel, [0, 1]);
        assert_eq!(foc, None);
    }

    #[test]
    fn window_restore_preserves_maximized_and_minimized_state() {
        // Undoing a hide: never SW_SHOWNORMAL (1), which would
        // un-maximize or un-minimize the window.
        assert_eq!(reshow_command(false), 5); // SW_SHOW
        assert_eq!(reshow_command(true), 7); // SW_SHOWMINNOACTIVE
        // Bringing forward on request: restore only when
        // minimized, otherwise show as-is (maximized stays so).
        assert_eq!(activate_show_command(true), 9); // SW_RESTORE
        assert_eq!(activate_show_command(false), 5); // SW_SHOW
    }

    #[test]
    fn dark_msg_box_only_when_text_fits() {
        assert!(dark_msg_box_fits("short error"));
        assert!(dark_msg_box_fits(&"x".repeat(52 * 18)));
        // Past the height cap the native box takes over
        // instead of clipping the tail of the error.
        assert!(!dark_msg_box_fits(&"x".repeat(52 * 18 + 1)));
        assert!(!dark_msg_box_fits(&"line\n".repeat(19)));
        assert_eq!(msg_box_wrapped_lines(""), 1);
        // Wide glyphs and tabs measure by display width,
        // a NUL truncates the native conversion, and a
        // long caption clips in the fixed dialog width:
        // all three go to the native box.
        assert_eq!(msg_box_wrapped_lines(&"\u{6c49}".repeat(27)), 2);
        assert!(!dark_msg_box_fits(&"\u{6c49}".repeat(52 * 9 + 1)));
        assert_eq!(msg_box_wrapped_lines("\t\t\t\t\t\t\t"), 2);
        assert!(!dark_msg_box_fits("error\0tail"));
        assert!(!dark_msg_box_fits_captioned(&"c".repeat(53), "error"));
        assert!(dark_msg_box_fits_captioned("RustRAR", "error"));
        // Half as many wide characters fill the same lines.
        assert!(dark_msg_box_fits(&"\u{6f22}".repeat(26 * 18)));
        assert!(!dark_msg_box_fits(&"\u{6f22}".repeat(26 * 18 + 1)));
        assert_eq!(msg_box_wrapped_lines("\t"), 1);
        assert_eq!(
            msg_box_wrapped_lines(&format!("{}\tx", "x".repeat(51))),
            2
        );
    }

    #[test]
    fn address_history_dedupes_and_caps() {
        let mut h = vec!["C:\\a".to_string(), "C:\\b".to_string()];
        push_address_history(&mut h, "c:\\A", 3);
        assert_eq!(h, ["c:\\A", "C:\\b"]);
        push_address_history(&mut h, "C:\\c", 2);
        assert_eq!(h, ["C:\\c", "c:\\A"]);
        push_address_history(&mut h, "  ", 2);
        assert_eq!(h.len(), 2);
    }

    #[test]
    fn archive_tree_shape() {
        let names = vec![
            "a/b/c.txt".to_string(),
            "a/d.txt".to_string(),
            "top.txt".to_string(),
            "a/b/".to_string(),
        ];
        let nodes = archive_tree_nodes("x.zip", &names);
        let vals: Vec<&str> = nodes.iter().map(|n| n.value.as_str()).collect();
        assert_eq!(vals, ["", "a/", "a/b/"]);
        assert_eq!(nodes[2].label, "b");
        assert_eq!(nodes[2].depth, 2);
    }

    #[test]
    fn disk_tree_expands_current_chain() {
        let drives = vec!["C:\\".to_string(), "D:\\".to_string()];
        let anc = vec![
            "C:\\".to_string(),
            "C:\\Users".to_string(),
            "C:\\Users\\user".to_string(),
        ];
        let nodes = disk_tree_nodes(&drives, &anc);
        let vals: Vec<&str> = nodes.iter().map(|n| n.value.as_str()).collect();
        assert_eq!(vals, ["C:\\", "C:\\Users", "C:\\Users\\user", "D:\\"]);
        assert_eq!(nodes[2].depth, 2);
    }

    #[test]
    fn enablement_contexts() {
        let disk = UiState { has_archive: false, has_selection: false, clipboard_has_files: false, rows: 3 };
        assert!(!cmd_enabled(Cmd::ExtractTo, disk));
        assert!(!cmd_enabled(Cmd::View, disk));
        assert!(!cmd_enabled(Cmd::PasteFiles, disk));
        assert!(cmd_enabled(Cmd::Add, disk));
        assert!(cmd_enabled(Cmd::Find, disk));
        assert!(cmd_enabled(Cmd::SelectAll, disk));
        let arc = UiState { has_archive: true, has_selection: true, clipboard_has_files: true, rows: 1 };
        assert!(cmd_enabled(Cmd::ExtractTo, arc));
        assert!(cmd_enabled(Cmd::PasteFiles, arc));
        assert!(!cmd_enabled(
            Cmd::SelectAll,
            UiState { rows: 0, ..arc }
        ));
    }

    #[test]
    fn accelerators_match_tables() {
        assert_eq!(accelerator(0x72, false, false, false), Some(Accel::Cmd(Cmd::Find))); // F3
        assert_eq!(accelerator(0x2E, false, false, true), Some(Accel::DeletePermanent));
        assert_eq!(accelerator(0x21, true, false, false), Some(Accel::Parent)); // Ctrl+PgUp
        assert_eq!(accelerator(0x22, true, false, false), Some(Accel::EnterFolder));
        assert_eq!(accelerator(0x25, false, true, false), Some(Accel::HistoryBack));
        assert_eq!(accelerator(0x26, false, true, false), Some(Accel::Parent)); // Alt+Up
        assert_eq!(accelerator(0xDC, true, false, false), Some(Accel::Root));
        assert_eq!(accelerator(b'1' as u16, true, false, false), Some(Accel::Favorite(0)));
        assert_eq!(accelerator(b'0' as u16, true, false, false), Some(Accel::Favorite(9)));
        // Alt+F is a menu mnemonic, not an accelerator: falls through.
        assert_eq!(accelerator(b'F' as u16, false, true, false), None);
        // Plain typing falls through.
        assert_eq!(accelerator(b'A' as u16, false, false, false), None);
    }
}
