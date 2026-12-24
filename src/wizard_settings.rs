// Pure Wizard / Settings page data shared by the Win32 dialogs and
// unit tests: original page order, captions, instructions, branching,
// association set, and Settings defaults (REA ui-rea-report-2.md
// CONFIG*/WIZARD* templates, rea50/02-dialogs.md sections 8-9).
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
    fn wizard_level_never_best_by_default() {
        assert_eq!(wizard_level_index(false), 3); // Normal
        assert_eq!(wizard_level_index(true), 2); // Fast
    }
}
