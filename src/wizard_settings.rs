// Pure Wizard / Settings page data shared by the Win32 dialogs and
// unit tests: original page order, captions, instructions, branching,
// association set, and Settings defaults (original
// CONFIG*/WIZARD* templates, dialog sections 8-9).
// No Win32 types here so the logic is testable on any platform.
#![allow(dead_code)]

/// Settings property-sheet pages in original order. There is no
/// "General" page in the original; format/method/solid/overwrite live
/// in compression profiles and the Add/Extract dialogs.
pub const SETTINGS_TABS: [&str; 8] = [
    "Compression",
    "Paths",
    "File list",
    "Viewer",
    "Integration",
    "Interface",
    "Security",
    "System",
];
pub const TAB_COMPRESSION: usize = 0;
pub const TAB_PATHS: usize = 1;
pub const TAB_FILE_LIST: usize = 2;
pub const TAB_VIEWER: usize = 3;
pub const TAB_INTEGRATION: usize = 4;
pub const TAB_INTERFACE: usize = 5;
pub const TAB_SECURITY: usize = 6;
pub const TAB_SYSTEM: usize = 7;

/// Integration association checkboxes in template order/positions
/// (label, extension). The template has 18 checkboxes; TGZ has no
/// checkbox of its own and follows TAR, so 19 extensions register.
pub const ASSOCIATIONS: [(&str, &str); 18] = [
    ("&RAR", "rar"),
    ("&ZIP", "zip"),
    ("7Z", "7z"),
    ("ARJ", "arj"),
    ("BZ2", "bz2"),
    ("CAB", "cab"),
    ("GZ", "gz"),
    ("ISO", "iso"),
    ("JAR", "jar"),
    ("LZ", "lz"),
    ("LZH", "lzh"),
    ("TAR", "tar"),
    ("UUE", "uue"),
    ("XZ", "xz"),
    ("Z", "z"),
    ("ZIPX", "zipx"),
    ("ZST", "zst"),
    ("001", "001"),
];

/// Extensions registered for a set of association checkbox states:
/// the 18 template extensions plus "tgz" following TAR.
pub fn registered_extensions(checked: &[bool; 18]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = ASSOCIATIONS
        .iter()
        .zip(checked.iter())
        .filter(|(_, on)| **on)
        .map(|((_, ext), _)| *ext)
        .collect();
    if checked[11] {
        out.push("tgz");
    }
    out
}

/// Original default for a persisted Settings flag, used when the key
/// has never been saved. `None` = not a boolean Settings key.
pub fn settings_default(key: &str) -> Option<bool> {
    Some(match key {
        // Compression / Paths
        "temp_removable_only" => false,
        "restore_last_folder" => true,
        "append_archive_name" => true,
        "remove_redundant_folders" => true,
        // File list
        "grid_lines" => false,
        "full_row_select" => true,
        "list_checkboxes" => false,
        "single_click" => false,
        "folders_first" => true,
        "archives_first" => true,
        "ntfs_color" => true,
        "merge_volumes" => true,
        "show_seconds" => false,
        "exact_sizes" => false,
        // Viewer
        "viewer_autodetect_encoding" => true,
        "reuse_viewer" => false,
        "viewer_word_wrap" => true,
        // Integration: associations and shell integration are on by
        // default in the original installer/settings.
        "shell_integration" => true,
        "cascaded_menus" => true,
        "menu_icons" => true,
        "legacy_context_menus" => false,
        "desktop_shortcut" => false,
        "start_menu_shortcut" => true,
        "program_group" => true,
        // Interface
        "keep_history" => true,
        "history_in_dialogs" => true,
        "toolbar_labels" => true,
        "lock_toolbars" => false,
        "wizard_on_start" => false,
        "enable_sound" => true,
        "show_comment" => true,
        "comment_word_wrap" => true,
        "reuse_window" => false,
        "always_on_top" => false,
        "full_paths_title" => false,
        "windows_progress_bars" => true,
        "taskbar_progress_bar" => true,
        // Security
        "prohibited_types_enabled" => false,
        "motw_zone_only" => false,
        "propose_virus_scanner" => true,
        // System
        "low_priority" => false,
        "large_memory_pages" => false,
        "write_log" => true,
        "limit_log_size" => false,
        _ => return None,
    })
}

/// Resolve a persisted flag: explicit "1"/"0" wins, otherwise the
/// original default (false for unknown keys).
pub fn flag_or_default(saved: Option<&str>, key: &str) -> bool {
    match saved {
        Some("1") => true,
        Some("0") => false,
        _ => settings_default(key).unwrap_or(false),
    }
}

// ---------------------------------------------------------------------------
// Settings consumers: pure decisions shared by the Win32 front end,
// the core extraction path, and unit tests. A key listed in
// INERT_SETTINGS is persisted/exported but has no consumer yet; the
// reason is recorded there instead of faking an effect.
// ---------------------------------------------------------------------------

/// Persisted Settings keys with no real consumer yet, and why.
/// Everything else the Settings dialog writes is read by the GUI,
/// the shell integration, or the core extraction path.
pub const INERT_SETTINGS: &[(&str, &str)] = &[];

/// Settings > Compression "Maximum dictionary size for
/// extraction" (whole GB, dialog-clamped 1..=1024, default 64):
/// refuse when the archive's declared dictionary exceeds it.
/// `declared` is None for formats that store no dictionary size;
/// those are never refused by this setting.
pub fn dict_extract_refused(declared: Option<u64>, limit_bytes: u64) -> bool {
    match declared {
        Some(bytes) => limit_bytes > 0 && bytes > limit_bytes,
        None => false,
    }
}

/// Settings > File list "Use NTFS color scheme": Explorer colors
/// compressed entries blue and encrypted entries green. Returns
/// a COLORREF (0x00BBGGRR) for the row text, or None for the
/// default color. Encrypted wins when both bits are set (the
/// NTFS states are mutually exclusive in practice).
pub fn ntfs_text_color(dos_attrs: u32, dark: bool) -> Option<u32> {
    const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;
    const FILE_ATTRIBUTE_ENCRYPTED: u32 = 0x0000_4000;
    if dos_attrs & FILE_ATTRIBUTE_ENCRYPTED != 0 {
        Some(if dark { 0x0070_D060 } else { 0x0000_8000 })
    } else if dos_attrs & FILE_ATTRIBUTE_COMPRESSED != 0 {
        Some(if dark { 0x00F0_A060 } else { 0x00FF_0000 })
    } else {
        None
    }
}

/// Settings > Interface "Lock toolbars": unlocked toolbars carry
/// CCS_ADJUSTABLE (customize dialog) and TBSTYLE_ALTDRAG
/// (Alt+drag button rearrange); locked toolbars carry neither.
/// Returns (mask, value) style bits to apply.
pub fn toolbar_lock_bits(locked: bool) -> (u32, u32) {
    const CCS_ADJUSTABLE: u32 = 0x0000_0020;
    const TBSTYLE_ALTDRAG: u32 = 0x0000_0400;
    let bits = CCS_ADJUSTABLE | TBSTYLE_ALTDRAG;
    (bits, if locked { 0 } else { bits })
}

/// Does `name`'s extension appear in a user extension list such as
/// "*.exe; dll, *.html"? Empty list matches nothing.
pub fn ext_list_matches(name: &str, list: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let Some((_, ext)) = base.rsplit_once('.') else {
        return false;
    };
    if ext.is_empty() {
        return false;
    }
    list.split([';', ',', ' '])
        .map(|t| t.trim().trim_start_matches("*.").trim_start_matches('.'))
        .any(|t| !t.is_empty() && t.eq_ignore_ascii_case(ext))
}

/// Built-in archive extensions (the ones double-click opens as an
/// archive without asking the shell).
pub const ARCHIVE_EXTS: [&str; 22] = [
    "rar", "zip", "7z", "tar", "gz", "bz2", "xz", "zst", "jar", "iso", "udf", "cab", "arj",
    "lzh", "lha", "tgz", "tbz", "zipx", "uue", "uu", "z", "001",
];

/// "File types to open as archives first" plus the built-ins.
pub fn opens_as_archive(name: &str, archive_first_types: &str) -> bool {
    ext_list_matches(name, &ARCHIVE_EXTS.join(";"))
        || ext_list_matches(name, archive_first_types)
}

/// Sort rank for "Show archives first": archives (built-in or user
/// types) before other files; folders are ranked by the caller.
pub fn archive_first_rank(name: &str, archives_first: bool, types: &str) -> u8 {
    if archives_first && opens_as_archive(name, types) {
        0
    } else {
        1
    }
}

/// Non-first volume of a multi-volume set: name.part2.rar,
/// name.r00, name.zip.002, name.002. Part 1 / the plain archive
/// is never hidden by "Merge volumes contents".
pub fn is_nonfirst_volume(name: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).to_lowercase();
    // name.partN.<ext> / name.partN
    if let Some(idx) = base.rfind(".part") {
        let tail = &base[idx + 5..];
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            return digits.parse::<u64>().map(|n| n > 1).unwrap_or(false);
        }
    }
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return false;
    };
    // Old RAR volumes: name.r00, name.r01, ... (r00 is volume 2).
    if ext.len() == 3
        && ext.starts_with('r')
        && ext[1..].chars().all(|c| c.is_ascii_digit())
        && !stem.is_empty()
    {
        return true;
    }
    // Split volumes: name.zip.002 / name.002 (001 is the first).
    if ext.len() >= 3 && ext.chars().all(|c| c.is_ascii_digit()) {
        return ext.parse::<u64>().map(|n| n > 1).unwrap_or(false);
    }
    false
}

/// File-list size cell: exact grouped bytes, or a compact human
/// size when "Exact sizes" is off.
pub fn size_text(bytes: u64, exact: bool) -> String {
    if exact {
        let s = bytes.to_string();
        let mut out = String::new();
        for (i, b) in s.bytes().enumerate() {
            if i > 0 && (s.len() - i) % 3 == 0 {
                out.push(',');
            }
            out.push(b as char);
        }
        return out;
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// File-list time cell. `modified` is "YYYY-MM-DD HH:MM" (or empty);
/// "Show seconds" appends the seconds from the epoch value when
/// one is known.
pub fn time_text(modified: &str, epoch_secs: i64, show_seconds: bool) -> String {
    if show_seconds && epoch_secs > 0 && modified.len() == 16 {
        format!("{modified}:{:02}", epoch_secs.rem_euclid(60))
    } else {
        modified.to_string()
    }
}

/// "Remove redundant folders from extraction path": collapse a
/// trailing run of identical folder components (…\foo\foo -> …\foo),
/// which the append-archive-name default produces when the archive
/// already sits in a folder named after it.
pub fn collapse_redundant_dest(dest: &str) -> String {
    let sep = if dest.contains('\\') { '\\' } else { '/' };
    let mut parts: Vec<&str> = dest.split(sep).collect();
    while parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let prev = parts[parts.len() - 2];
        if !last.is_empty() && last.eq_ignore_ascii_case(prev) {
            parts.pop();
        } else {
            break;
        }
    }
    parts.join(&sep.to_string())
}

/// Start-up folder choice: an explicit start-up folder wins; else
/// the restored last folder when that option is on; else None
/// (keep the process working directory).
pub fn startup_choice<'a>(
    startup_folder: &'a str,
    restore_last: bool,
    last_folder: &'a str,
) -> Option<&'a str> {
    if !startup_folder.trim().is_empty() {
        Some(startup_folder.trim())
    } else if restore_last && !last_folder.trim().is_empty() {
        Some(last_folder.trim())
    } else {
        None
    }
}

/// "Limit log file size": keep the newest whole lines that fit in
/// `limit_bytes`. A single oversized last line is kept whole.
pub fn truncate_log_tail(text: &str, limit_bytes: usize) -> &str {
    if text.len() <= limit_bytes {
        return text;
    }
    let start = text.len() - limit_bytes;
    // Advance to the next line boundary (and a char boundary).
    let mut i = start;
    while i < text.len() && !text.is_char_boundary(i) {
        i += 1;
    }
    match text[i..].find('\n') {
        Some(nl) if i + nl + 1 < text.len() => &text[i + nl + 1..],
        _ => &text[i..],
    }
}

/// Title-bar text: full path when "Full paths in title bar" is on,
/// otherwise just the final component.
pub fn title_text(full_paths: bool, path: &str) -> String {
    if full_paths {
        return path.to_string();
    }
    let trimmed = path.trim_end_matches(['/', '\\']);
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

/// Viewer decision for one entry. `kind` is the persisted
/// viewer_type (internal/external/associated/ask). The
/// unpack-everything / ignore-modifications extension lists win
/// over the plain kind, as in the original.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ViewerAction {
    Internal,
    External,
    Associated,
    Ask,
    /// Extract the whole archive to temp, then open the entry.
    UnpackAll,
    /// Open associated, but never watch/repack modifications.
    IgnoreModifications,
}

pub fn viewer_action(
    kind: &str,
    name: &str,
    unpack_everything_for: &str,
    ignore_modifications_for: &str,
) -> ViewerAction {
    if ext_list_matches(name, ignore_modifications_for) {
        return ViewerAction::IgnoreModifications;
    }
    if ext_list_matches(name, unpack_everything_for) {
        return ViewerAction::UnpackAll;
    }
    match kind {
        "external" => ViewerAction::External,
        "associated" => ViewerAction::Associated,
        "ask" => ViewerAction::Ask,
        _ => ViewerAction::Internal,
    }
}

/// Internal-viewer text decode. Autodetect: UTF-16 LE/BE BOM, UTF-8
/// BOM, else UTF-8 with lossy fallback. Without autodetect the
/// bytes are read as Windows-1252 (the legacy ANSI code page).
pub fn decode_viewer_text(bytes: &[u8], autodetect: bool) -> String {
    if autodetect {
        if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        let rest = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        return String::from_utf8_lossy(rest).into_owned();
    }
    // Windows-1252 high range; 0xA0..=0xFF match Latin-1.
    const CP1252: [char; 32] = [
        '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}',
        '\u{017D}', '\u{FFFD}', '\u{FFFD}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
    ];
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0x9F => CP1252[(b - 0x80) as usize],
            _ => b as char,
        })
        .collect()
}

/// Expand tabs to the viewer's tab size (columns reset per line).
pub fn expand_tabs(text: &str, tab_size: usize) -> String {
    let tab = tab_size.clamp(1, 32);
    let mut out = String::with_capacity(text.len());
    let mut col = 0usize;
    for c in text.chars() {
        match c {
            '\t' => {
                let spaces = tab - (col % tab);
                out.extend(std::iter::repeat(' ').take(spaces));
                col += spaces;
            }
            '\n' => {
                out.push(c);
                col = 0;
            }
            _ => {
                out.push(c);
                col += 1;
            }
        }
    }
    out
}

/// Zone.Identifier stream content for MOTW propagation. Zone-only
/// writes just the zone; otherwise the archive is recorded as the
/// referrer, like a browser download.
pub fn motw_content(zone_only: bool, archive_path: &str) -> String {
    if zone_only || archive_path.is_empty() {
        "[ZoneTransfer]\r\nZoneId=3\r\n".to_string()
    } else {
        format!(
            "[ZoneTransfer]\r\nZoneId=3\r\nRefererUrl=file:///{}\r\n",
            archive_path.replace('\\', "/").trim_start_matches('/')
        )
    }
}

/// "Wipe temporary files" decision: never / always / encrypted
/// only (a password was involved in producing the temp files).
pub fn wipe_applies(mode: &str, password_involved: bool) -> bool {
    match mode {
        "always" => true,
        "encrypted" => password_involved,
        _ => false,
    }
}

/// "Use only for removable disks" (temp folder): the custom temp
/// folder applies unconditionally, or only when the archive being
/// worked on sits on a removable disk.
pub fn temp_folder_applies(removable_only: bool, archive_on_removable: bool) -> bool {
    !removable_only || archive_on_removable
}

/// Completion sound: long operations beep, plain navigation
/// (opening an archive/file) does not.
pub fn sound_for_operation(title: &str) -> bool {
    !title.starts_with("Opening")
}

/// Extended list-view style bits from the File list settings.
/// Returns (mask, value) for LVM_SETEXTENDEDLISTVIEWSTYLE.
pub fn list_style_bits(
    grid_lines: bool,
    full_row_select: bool,
    checkboxes: bool,
    single_click: bool,
    underline_names: usize,
) -> (isize, isize) {
    const GRIDLINES: isize = 0x0000_0001;
    const CHECKBOXES: isize = 0x0000_0004;
    const FULLROWSELECT: isize = 0x0000_0020;
    const ONECLICKACTIVATE: isize = 0x0000_0040;
    const TWOCLICKACTIVATE: isize = 0x0000_0080;
    const UNDERLINEHOT: isize = 0x0000_0800;
    const UNDERLINECOLD: isize = 0x0000_1000;
    let mask = GRIDLINES
        | CHECKBOXES
        | FULLROWSELECT
        | ONECLICKACTIVATE
        | TWOCLICKACTIVATE
        | UNDERLINEHOT
        | UNDERLINECOLD;
    let mut value = 0isize;
    if grid_lines {
        value |= GRIDLINES;
    }
    if checkboxes {
        value |= CHECKBOXES;
    }
    if full_row_select {
        value |= FULLROWSELECT;
    }
    if single_click {
        value |= ONECLICKACTIVATE | UNDERLINEHOT;
    } else {
        value |= TWOCLICKACTIVATE;
    }
    match underline_names {
        1 => value |= UNDERLINEHOT,
        2 => value |= UNDERLINEHOT | UNDERLINECOLD,
        _ => {}
    }
    (mask, value)
}

// ---------------------------------------------------------------------------
// Wizard: 4 original pages. Page indices double as tab indices in the
// hidden-tab dialog engine.
// ---------------------------------------------------------------------------
pub const WIZARD_CMD: usize = 0;
pub const WIZARD_ARC: usize = 1;
pub const WIZARD_EXTR: usize = 2;
pub const WIZARD_ADDOPT: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WizardOp {
    Unpack,
    Create,
    AddToExisting,
}

impl WizardOp {
    /// Radio order on WIZARDCMD: Unpack, Create, Add to existing.
    pub fn from_radio(index: usize) -> Self {
        match index {
            1 => WizardOp::Create,
            2 => WizardOp::AddToExisting,
            _ => WizardOp::Unpack,
        }
    }
}

/// Page after `page` for this operation, or None on the last page
/// (Finish). Unpack branches to the folder page, Create/Add branch
/// to archiving options; both go through the archive page.
pub fn wizard_next(op: WizardOp, page: usize) -> Option<usize> {
    match page {
        WIZARD_CMD => Some(WIZARD_ARC),
        WIZARD_ARC => Some(match op {
            WizardOp::Unpack => WIZARD_EXTR,
            WizardOp::Create | WizardOp::AddToExisting => WIZARD_ADDOPT,
        }),
        _ => None,
    }
}

/// Page before `page`, or None on the first page (Back disabled).
pub fn wizard_back(page: usize) -> Option<usize> {
    match page {
        WIZARD_ARC => Some(WIZARD_CMD),
        WIZARD_EXTR | WIZARD_ADDOPT => Some(WIZARD_ARC),
        _ => None,
    }
}

/// Per-page caption. The template captions carry three spaces after
/// the colon ("Wizard:   Choose the operation"); keep them.
pub fn wizard_caption(page: usize) -> &'static str {
    match page {
        WIZARD_ARC => "Wizard:   Choose the archive",
        WIZARD_EXTR => "Wizard:   Choose a folder for unpacked files",
        WIZARD_ADDOPT => "Wizard:   Archiving options",
        _ => "Wizard:   Choose the operation",
    }
}

/// Instruction text at 54,5,216x38. CMD/EXTR/ADDOPT texts are the
/// template statics; the ARC page static is empty in the template
/// and filled at runtime from string table 1060-1062 per operation.
pub fn wizard_instruction(op: WizardOp, page: usize) -> &'static str {
    match page {
        WIZARD_ARC => match op {
            WizardOp::Unpack => {
                "Please select an archive to unpack and press \"Next\" button.\n\
                 You may drop the archive icon to this dialog or use \"Browse...\" \
                 button to find the archive manually."
            }
            WizardOp::Create => {
                "Please enter an archive name to create and press \"Next\" button. \
                 Either enter it manually or use \"Browse...\" to choose a folder \
                 and name for the created archive."
            }
            WizardOp::AddToExisting => {
                "Please select an archive to update and press \"Next\" button.\n\
                 You may drop the archive icon to this dialog or use \"Browse...\" \
                 button to find the archive manually."
            }
        },
        WIZARD_EXTR => {
            "Please choose a folder to place unpacked files and press \"Finish\". \
             You may use the proposed folder or press \"Browse\" to select another one."
        }
        WIZARD_ADDOPT => {
            "Here you may set some additional archiving options. Press \"Finish\" when done."
        }
        _ => {
            "Please choose what you wish to do and press \"Next\" button.\n\
             For example, if you need to extract contents of RAR, ZIP or other \
             archive file, select \"Unpack an archive\"."
        }
    }
}

/// Split-size unit combo items (WIZARDADDOPT 108).
pub const SPLIT_UNITS: [&str; 3] = ["KB", "MB", "GB"];
pub const SPLIT_UNIT_DEFAULT: usize = 1; // MB

/// Parse the wizard split size: empty/zero = no split, otherwise a
/// positive number (fractions allowed) times the unit. Err on junk
/// so Finish can refuse instead of silently not splitting.
pub fn parse_split_size(text: &str, unit_index: usize) -> Result<Option<u64>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let value: f64 = text
        .parse()
        .map_err(|_| format!("Bad split size: {text}"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("Bad split size: {text}"));
    }
    if value == 0.0 {
        return Ok(None);
    }
    let mult: f64 = match unit_index {
        0 => 1024.0,
        2 => 1024.0 * 1024.0 * 1024.0,
        _ => 1024.0 * 1024.0,
    };
    let bytes = value * mult;
    if bytes < 1.0 || bytes > u64::MAX as f64 {
        return Err(format!("Bad split size: {text}"));
    }
    Ok(Some(bytes as u64))
}

/// "Faster, but less tight compression" maps to the Fast level;
/// unchecked is the original Normal default (-m3 class), never Best.
pub fn wizard_level_index(faster: bool) -> usize {
    // LEVEL_NAMES index: Store/Fastest/Fast/Normal/Good/Best.
    if faster {
        2
    } else {
        3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_tabs_are_the_original_eight() {
        assert_eq!(SETTINGS_TABS.len(), 8);
        assert!(!SETTINGS_TABS.contains(&"General"));
        assert_eq!(SETTINGS_TABS[TAB_COMPRESSION], "Compression");
        assert_eq!(SETTINGS_TABS[TAB_INTEGRATION], "Integration");
        assert_eq!(SETTINGS_TABS[TAB_SYSTEM], "System");
    }

    #[test]
    fn associations_template_order_and_tgz_follows_tar() {
        assert_eq!(ASSOCIATIONS.len(), 18);
        assert_eq!(ASSOCIATIONS[0], ("&RAR", "rar"));
        assert_eq!(ASSOCIATIONS[17], ("001", "001"));
        let all = [true; 18];
        let exts = registered_extensions(&all);
        assert_eq!(exts.len(), 19);
        assert!(exts.contains(&"tgz"));
        let mut no_tar = [true; 18];
        no_tar[11] = false;
        assert_eq!(registered_extensions(&no_tar).len(), 17);
        assert!(!registered_extensions(&[false; 18]).contains(&"tgz"));
    }

    #[test]
    fn defaults_original_and_explicit_wins() {
        assert!(flag_or_default(None, "shell_integration"));
        assert!(flag_or_default(None, "cascaded_menus"));
        assert!(!flag_or_default(None, "wizard_on_start"));
        assert!(!flag_or_default(Some("0"), "shell_integration"));
        assert!(flag_or_default(Some("1"), "wizard_on_start"));
        assert!(!flag_or_default(None, "no_such_key"));
        assert_eq!(settings_default("no_such_key"), None);
    }

    #[test]
    fn wizard_branching() {
        assert_eq!(wizard_next(WizardOp::Unpack, WIZARD_CMD), Some(WIZARD_ARC));
        assert_eq!(wizard_next(WizardOp::Unpack, WIZARD_ARC), Some(WIZARD_EXTR));
        assert_eq!(
            wizard_next(WizardOp::Create, WIZARD_ARC),
            Some(WIZARD_ADDOPT)
        );
        assert_eq!(
            wizard_next(WizardOp::AddToExisting, WIZARD_ARC),
            Some(WIZARD_ADDOPT)
        );
        assert_eq!(wizard_next(WizardOp::Unpack, WIZARD_EXTR), None);
        assert_eq!(wizard_next(WizardOp::Create, WIZARD_ADDOPT), None);
        assert_eq!(wizard_back(WIZARD_CMD), None);
        assert_eq!(wizard_back(WIZARD_EXTR), Some(WIZARD_ARC));
        assert_eq!(wizard_back(WIZARD_ADDOPT), Some(WIZARD_ARC));
        assert_eq!(WizardOp::from_radio(0), WizardOp::Unpack);
        assert_eq!(WizardOp::from_radio(1), WizardOp::Create);
        assert_eq!(WizardOp::from_radio(2), WizardOp::AddToExisting);
    }

    #[test]
    fn wizard_captions_and_instructions() {
        assert_eq!(wizard_caption(WIZARD_CMD), "Wizard:   Choose the operation");
        assert_eq!(
            wizard_caption(WIZARD_EXTR),
            "Wizard:   Choose a folder for unpacked files"
        );
        assert!(wizard_instruction(WizardOp::Unpack, WIZARD_ARC)
            .contains("select an archive to unpack"));
        assert!(wizard_instruction(WizardOp::Create, WIZARD_ARC)
            .contains("enter an archive name to create"));
        assert!(wizard_instruction(WizardOp::AddToExisting, WIZARD_ARC)
            .contains("select an archive to update"));
        assert!(wizard_instruction(WizardOp::Unpack, WIZARD_CMD).contains("Unpack an archive"));
    }

    #[test]
    fn split_size_parsing() {
        assert_eq!(parse_split_size("", 1), Ok(None));
        assert_eq!(parse_split_size("0", 1), Ok(None));
        assert_eq!(parse_split_size("10", 1), Ok(Some(10 * 1024 * 1024)));
        assert_eq!(parse_split_size("700", 0), Ok(Some(700 * 1024)));
        assert_eq!(parse_split_size("1.5", 2), Ok(Some(1610612736)));
        assert!(parse_split_size("abc", 1).is_err());
        assert!(parse_split_size("-5", 1).is_err());
    }

    #[test]
    fn ext_lists_and_archive_first() {
        assert!(ext_list_matches("a/b.HTML", "*.html; dll"));
        assert!(ext_list_matches("x.dll", "*.html; dll"));
        assert!(!ext_list_matches("x.exe", "*.html; dll"));
        assert!(!ext_list_matches("noext", "html"));
        assert!(!ext_list_matches("x.html", ""));
        assert!(opens_as_archive("a.rar", ""));
        assert!(opens_as_archive("a.epub", "*.epub"));
        assert!(!opens_as_archive("a.epub", ""));
        assert_eq!(archive_first_rank("a.zip", true, ""), 0);
        assert_eq!(archive_first_rank("a.zip", false, ""), 1);
        assert_eq!(archive_first_rank("a.txt", true, ""), 1);
    }

    #[test]
    fn nonfirst_volumes_hidden_only() {
        assert!(is_nonfirst_volume("a.part2.rar"));
        assert!(is_nonfirst_volume("a.part10.rar"));
        assert!(!is_nonfirst_volume("a.part1.rar"));
        assert!(is_nonfirst_volume("a.r00"));
        assert!(is_nonfirst_volume("a.zip.002"));
        assert!(!is_nonfirst_volume("a.zip.001"));
        assert!(!is_nonfirst_volume("a.rar"));
        assert!(!is_nonfirst_volume("party.rar"));
    }

    #[test]
    fn size_and_time_cells() {
        assert_eq!(size_text(1234567, true), "1,234,567");
        assert_eq!(size_text(512, false), "512 B");
        assert_eq!(size_text(1536, false), "1.5 KB");
        assert_eq!(
            time_text("2026-12-30 14:05", 61, true),
            "2026-12-30 14:05:01"
        );
        assert_eq!(time_text("2026-12-30 14:05", 61, false), "2026-12-30 14:05");
        assert_eq!(time_text("", 61, true), "");
    }

    #[test]
    fn redundant_dest_and_startup() {
        assert_eq!(collapse_redundant_dest(r"C:\dl\foo\foo"), r"C:\dl\foo");
        assert_eq!(collapse_redundant_dest(r"C:\dl\foo\bar"), r"C:\dl\foo\bar");
        assert_eq!(collapse_redundant_dest("/dl/Foo/foo"), "/dl/Foo");
        assert_eq!(startup_choice(" D:\\x ", true, "C:\\y"), Some("D:\\x"));
        assert_eq!(startup_choice("", true, "C:\\y"), Some("C:\\y"));
        assert_eq!(startup_choice("", false, "C:\\y"), None);
        assert_eq!(startup_choice("", true, ""), None);
    }

    #[test]
    fn log_tail_keeps_newest_lines() {
        let text = "one\ntwo\nthree\n";
        assert_eq!(truncate_log_tail(text, 100), text);
        assert_eq!(truncate_log_tail(text, 10), "three\n");
        assert_eq!(truncate_log_tail("abcdefghij", 4), "ghij");
    }

    #[test]
    fn title_and_viewer_decisions() {
        assert_eq!(title_text(true, r"C:\a\b.rar"), r"C:\a\b.rar");
        assert_eq!(title_text(false, r"C:\a\b.rar"), "b.rar");
        assert_eq!(title_text(false, "/a/b/"), "b");
        assert_eq!(
            viewer_action("internal", "x.html", "*.html", ""),
            ViewerAction::UnpackAll
        );
        assert_eq!(
            viewer_action("internal", "x.html", "*.html", "*.html"),
            ViewerAction::IgnoreModifications
        );
        assert_eq!(
            viewer_action("ask", "x.txt", "", ""),
            ViewerAction::Ask
        );
        assert_eq!(
            viewer_action("bogus", "x.txt", "", ""),
            ViewerAction::Internal
        );
    }

    #[test]
    fn viewer_decode_and_tabs() {
        assert_eq!(decode_viewer_text(&[0xFF, 0xFE, b'a', 0], true), "a");
        assert_eq!(decode_viewer_text(&[0xEF, 0xBB, 0xBF, b'a'], true), "a");
        assert_eq!(decode_viewer_text(&[0x93], false), "\u{201C}");
        assert_eq!(decode_viewer_text(&[0xE9], false), "é");
        assert_eq!(expand_tabs("a\tb", 4), "a   b");
        assert_eq!(expand_tabs("ab\tc\nd\te", 4), "ab  c\nd   e");
    }

    #[test]
    fn motw_wipe_temp_sound() {
        assert_eq!(motw_content(true, r"C:\a.zip"), "[ZoneTransfer]\r\nZoneId=3\r\n");
        assert!(motw_content(false, r"C:\a.zip").contains("RefererUrl=file:///C:/a.zip"));
        assert!(wipe_applies("always", false));
        assert!(wipe_applies("encrypted", true));
        assert!(!wipe_applies("encrypted", false));
        assert!(!wipe_applies("never", true));
        assert!(temp_folder_applies(false, false));
        assert!(!temp_folder_applies(true, false));
        assert!(temp_folder_applies(true, true));
        assert!(sound_for_operation("Extracting x"));
        assert!(!sound_for_operation("Opening archive"));
    }

    #[test]
    fn list_style_bits_from_settings() {
        let (mask, value) = list_style_bits(true, true, false, false, 0);
        assert_eq!(value & 0x1, 0x1); // gridlines
        assert_eq!(value & 0x20, 0x20); // full row select
        assert_eq!(value & 0x80, 0x80); // two-click activate
        assert_eq!(mask & 0x1_0000, 0); // double-buffer untouched
        let (_, single) = list_style_bits(false, false, true, true, 2);
        assert_eq!(single & 0x40, 0x40); // one-click
        assert_eq!(single & 0x4, 0x4); // checkboxes
        assert_eq!(single & 0x1800, 0x1800); // underline hot+cold
    }

    #[test]
    fn inert_settings_documented() {
        // Every persisted Settings key has a consumer now.
        assert!(INERT_SETTINGS.is_empty());
    }

    #[test]
    fn last_seven_settings_decisions() {
        // Dictionary cap: at the limit passes, over refuses,
        // unknown dictionary never refuses.
        assert!(!dict_extract_refused(Some(1 << 30), 1 << 30));
        assert!(dict_extract_refused(Some((1 << 30) + 1), 1 << 30));
        assert!(!dict_extract_refused(Some(64 << 30), 64 << 30));
        assert!(!dict_extract_refused(None, 1 << 30));
        assert!(!dict_extract_refused(Some(1 << 30), 0));
        // NTFS colors: compressed blue, encrypted green.
        assert_eq!(ntfs_text_color(0x800, false), Some(0x00FF_0000));
        assert_eq!(ntfs_text_color(0x4000, false), Some(0x0000_8000));
        assert_eq!(ntfs_text_color(0x4800, false), Some(0x0000_8000));
        assert_eq!(ntfs_text_color(0x20, false), None);
        assert!(ntfs_text_color(0x800, true).is_some());
        // Toolbar lock bits.
        let (mask, locked) = toolbar_lock_bits(true);
        assert_eq!(locked & mask, 0);
        let (_, unlocked) = toolbar_lock_bits(false);
        assert_eq!(unlocked & mask, mask);
    }

    #[test]
    fn wizard_level_never_best_by_default() {
        assert_eq!(wizard_level_index(false), 3); // Normal
        assert_eq!(wizard_level_index(true), 2); // Fast
    }
}
